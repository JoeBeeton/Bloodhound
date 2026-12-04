package org.freedonia.bloodhound.worker.modules.portscan;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.worker.modules.SensitiveEnvironment;

/**
 * Wraps the {@code naabu} binary (MIT-licensed, ProjectDiscovery - installed
 * in the worker image alongside subfinder) via ProcessBuilder for Tier 2's
 * full 1-65535 port-range discovery.
 *
 * <p>Given a resolved IP (never a hostname - see DeepPortScanModule, which
 * resolves once and reuses the address for both this and Zgrab2Fetcher,
 * rather than letting naabu do its own separate DNS resolution). Same
 * process-handling pattern as every other subprocess wrapper in this module
 * (concurrent stderr drain to avoid pipe-buffer deadlock, hard wall-clock
 * timeout with forced destruction).
 *
 * <p><b>Why every deep scan reported zero open ports.</b> ProcessBuilder gives the child an open
 * pipe as stdin that this class never wrote to or closed. naabu, like subfinder (see
 * ExternalCliSubdomainSource, which hit and fixed the same thing), treats a piped stdin as a
 * target list and waits for it - here forever, until its own {@code -input-read-timeout}
 * (default 3m) fired: {@code [FTL] Could not run enumeration: Timeout}, exit 1, nothing on
 * stdout, after exactly 180s per address family. This class discarded stderr and never looked at
 * the exit code, so that fatal error was returned as "no open ports". Now: {@code -no-stdin}
 * plus an immediately closed stdin, and any run that does not end with exit 0 and no fatal
 * message is a {@link ScanModuleException}, never an empty result.
 *
 * <p>Flags chosen for how the worker actually runs (no capabilities, inside the VPN
 * namespace): {@code -scan-type c} - a TCP connect scan, the only kind possible without
 * CAP_NET_RAW (naabu would fall back to it anyway; stated so the behaviour does not depend on
 * that fallback). {@code -Pn} - no host-discovery phase, which without raw sockets could only
 * guess and would risk skipping a live host that ignores probes; the address is already known to
 * resolve. {@code -duc} - no update check call to ProjectDiscovery from inside a scan.
 *
 * <p><b>Speed and accuracy against hosts that silently drop closed ports</b> (most real ones),
 * measured in a production worker against a filtered host, other jobs running in the same VPN
 * namespace; see naabu 2.6.1 runner.go for the mechanics:
 * <ul>
 *   <li>{@code -timeout} is a goflags duration whose unit for a bare number is SECONDS (the help
 *       text says milliseconds). The original {@code -timeout 1500} meant 25 minutes, so each
 *       dropped port held its socket until the kernel gave up on the SYN (tcp_syn_retries=6,
 *       ~127s) and no full scan of a filtered host could finish - 300 ports did not complete in
 *       45s; with {@code 1500ms} they took 4s. Because naabu probes ports in random order, a
 *       killed run had reached a random subset of the open ports: the "missed in one run, found
 *       in another" results. (Ports printed twice are naabu's live line plus its end-of-run
 *       summary; the parser deduplicates.)</li>
 *   <li>In connect mode naabu's concurrency IS {@code -rate} (one in-flight dial per rate slot;
 *       {@code -c} plays no part), so throughput against a dropping host is rate / timeout:
 *       600 / 1.5s = 400 probes/s, a 65535-port pass in ~165s (measured 168-169s, three runs,
 *       identical port lists each time).</li>
 *   <li>File descriptors are not a limit: the container's soft nofile is 1024, but the Go
 *       runtime raises naabu's own soft limit to the hard limit (524288) at start-up.</li>
 *   <li>Conntrack is the shared limit. Every probe of a dropped port leaves a SYN_SENT entry for
 *       120s in the VPN namespace's table (nf_conntrack_max 262144, shared with the other two
 *       workers and every other scanner there); when it fills, the namespace drops new
 *       connections of every kind. At 400 probes/s one scan holds ~50k entries (measured
 *       +52k); three concurrent deep scans stay well inside the table. This, not speed, is why
 *       the rate is not higher.</li>
 *   <li>1.5s per probe leaves room for one kernel SYN retransmission (initial RTO 1s) over the
 *       VPN, and {@code -retries 2} runs a second full pass (naabu counts passes, not extra
 *       attempts: {@code -retries 1} is a single pass) that re-probes every port not yet found
 *       open - accuracy over speed, ~330s per family.</li>
 * </ul>
 */
public class NaabuFetcher {

    static final String PORT_RANGE = "1-65535";
    static final int PROBE_TIMEOUT_MS = 1500;
    static final int RATE = 600;
    static final int PASSES = 2;

    /**
     * Per address family. Two passes against a filtered host take ~330s (see the class doc);
     * this allows twice that for contention on the shared VPN exit. A run that still has not
     * finished fails the job rather than reporting a partial range. DeepPortScanModule's
     * worstCaseSeconds() checks this, for two families plus identification, against the
     * PORT_SCAN_DEEP job deadline.
     */
    static final long HARD_TIMEOUT_SECONDS = 720;

    /** After stdout closes, how long the process gets to exit before it counts as a failure. */
    private static final long EXIT_WAIT_SECONDS = 10;

    /**
     * Total stdout read before the run is abandoned as a failure. Lines are parsed as they arrive
     * and not kept, so this bounds time spent, not memory. A host answering on every port gives
     * 65535 lines of ~110 bytes, printed live and again in naabu's end-of-run summary: ~15MB.
     */
    private static final long MAX_OUTPUT_BYTES = 32_000_000L;

    /** A result line is ~110 bytes; anything far longer is not one and is skipped unparsed. */
    private static final int MAX_LINE_BYTES = 4096;

    private static final int STDERR_TAIL_BYTES = 4096;

    /** How much of the stderr tail goes into the exception message (and so error_detail). */
    private static final int STDERR_IN_MESSAGE_CHARS = 1000;

    private static final ScheduledExecutorService WATCHDOG = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread thread = new Thread(r, "naabu-watchdog");
        thread.setDaemon(true);
        return thread;
    });

    private final Function<String, List<String>> commandFor;
    private final long hardTimeoutSeconds;

    public NaabuFetcher() {
        this(NaabuFetcher::command, HARD_TIMEOUT_SECONDS);
    }

    /** For tests: a stand-in command (a real {@code sh} process) and a short timeout. */
    NaabuFetcher(Function<String, List<String>> commandFor, long hardTimeoutSeconds) {
        this.commandFor = commandFor;
        this.hardTimeoutSeconds = hardTimeoutSeconds;
    }

    /**
     * naabu's argv for one address - pure, so the flags are pinned by a unit test. {@code ip}
     * must already be a validated IP literal (see {@link #requireIpLiteral}); it is one argv
     * element, never passed through a shell.
     */
    static List<String> command(String ip) {
        return List.of(
                "naabu",
                "-host", ip,
                "-p", PORT_RANGE,
                "-scan-type", "c",
                "-Pn",
                "-json",
                "-silent",
                "-no-color",
                "-duc",
                "-no-stdin",
                // Explicit unit - a bare number is seconds, see the class doc.
                "-timeout", PROBE_TIMEOUT_MS + "ms",
                "-retries", String.valueOf(PASSES),
                "-rate", String.valueOf(RATE));
    }

    /**
     * The address in the textual form naabu gets, after checking it really is a plain IPv4/IPv6
     * literal: it comes from DualStackResolver, but this is the boundary where it becomes a
     * command-line argument, so a value that could be read as an option (leading '-'), a hostname
     * (naabu would resolve it itself, past the SSRF check) or a scoped address is refused here.
     */
    static String requireIpLiteral(InetAddress address) throws ScanModuleException {
        if (!(address instanceof Inet4Address) && !(address instanceof Inet6Address)) {
            throw new ScanModuleException("refusing to run naabu: not an IP address: " + address);
        }
        String ip = address.getHostAddress();
        if (!ip.matches("[0-9A-Fa-f:.]{2,45}")) {
            throw new ScanModuleException("refusing to pass an unexpected address form to naabu: " + ip);
        }
        try {
            if (!InetAddress.ofLiteral(ip).equals(address)) {
                throw new ScanModuleException("refusing to run naabu: address did not round-trip: " + ip);
            }
        } catch (IllegalArgumentException e) {
            throw new ScanModuleException("refusing to pass a non-literal address to naabu: " + ip, e);
        }
        return ip;
    }

    /**
     * The sorted, deduplicated open TCP ports naabu found on {@code address}. An empty list means
     * naabu completed a full scan and found nothing open; every other outcome (start failure,
     * timeout, non-zero exit, fatal message, runaway output) throws.
     */
    public List<Integer> scanOpenPorts(InetAddress address) throws ScanModuleException {
        String ip = requireIpLiteral(address);
        ProcessBuilder pb = new ProcessBuilder(commandFor.apply(ip));
        // naabu needs none of the worker's secrets (WORKER_API_KEY etc.), same as nuclei.
        SensitiveEnvironment.scrub(pb.environment());
        Process process = null;
        try {
            final Process started = pb.start();
            process = started;
            // EOF on stdin straight away - see the class doc. -no-stdin alone fixes naabu; this
            // keeps any future command from waiting on input that will never come.
            started.getOutputStream().close();

            StderrTail stderrTail = new StderrTail(STDERR_TAIL_BYTES);
            Thread stderrDrain = new Thread(() -> {
                try {
                    stderrTail.drain(started.getErrorStream());
                } catch (IOException ignored) {
                    // stream closed by destroyForcibly - whatever was captured is kept
                }
            }, "naabu-stderr");
            stderrDrain.setDaemon(true);
            stderrDrain.start();

            AtomicBoolean timedOut = new AtomicBoolean(false);
            ScheduledFuture<?> deadline = WATCHDOG.schedule(
                    () -> {
                        timedOut.set(true);
                        started.destroyForcibly();
                    },
                    hardTimeoutSeconds,
                    TimeUnit.SECONDS);
            StdoutResult stdout;
            try {
                stdout = readPorts(started.getInputStream(), address);
            } finally {
                deadline.cancel(false);
            }
            boolean exited = started.waitFor(EXIT_WAIT_SECONDS, TimeUnit.SECONDS);
            if (!exited) {
                started.destroyForcibly();
            }
            stderrDrain.join(2000);
            String stderr = abbreviate(stderrTail.text());

            if (timedOut.get()) {
                throw new ScanModuleException("naabu scan of " + ip + " exceeded the hard " + hardTimeoutSeconds
                        + "s timeout and was killed - port surface not evaluated" + stderrSuffix(stderr));
            }
            if (stdout.overflowed()) {
                throw new ScanModuleException("naabu output for " + ip + " exceeded " + MAX_OUTPUT_BYTES
                        + " bytes - scan abandoned, port surface not evaluated");
            }
            if (!exited) {
                throw new ScanModuleException("naabu closed its output for " + ip + " but did not exit within "
                        + EXIT_WAIT_SECONDS + "s - port surface not evaluated" + stderrSuffix(stderr));
            }
            int exitCode = started.exitValue();
            // A non-zero exit fails the job even when some ports were printed: a partial list
            // would let central-server resolve real open-port findings the scan never reached.
            if (exitCode != 0) {
                throw new ScanModuleException("naabu exited " + exitCode + " for " + ip
                        + " - port surface not evaluated" + stderrSuffix(stderr));
            }
            if (stderr.contains("[FTL]")) {
                throw new ScanModuleException(
                        "naabu reported a fatal error for " + ip + " - port surface not evaluated" + stderrSuffix(stderr));
            }
            return stdout.ports();
        } catch (IOException e) {
            throw new ScanModuleException("failed to invoke naabu for " + ip, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScanModuleException("naabu scan of " + ip + " was interrupted", e);
        } finally {
            if (process != null && process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }

    record StdoutResult(List<Integer> ports, boolean overflowed) {}

    /**
     * Streams stdout line by line into a port set: memory stays bounded by the 65535 possible
     * ports plus one {@link #MAX_LINE_BYTES} line, however much naabu writes. Stops (and reports
     * overflow) after {@link #MAX_OUTPUT_BYTES}.
     */
    static StdoutResult readPorts(InputStream stdout, InetAddress expected) throws IOException {
        SortedSet<Integer> ports = new TreeSet<>();
        ByteArrayOutputStream line = new ByteArrayOutputStream(256);
        boolean lineTooLong = false;
        long total = 0;
        byte[] buf = new byte[8192];
        try (InputStream in = stdout) {
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > MAX_OUTPUT_BYTES) {
                    return new StdoutResult(List.copyOf(ports), true);
                }
                for (int i = 0; i < n; i++) {
                    byte b = buf[i];
                    if (b == '\n') {
                        if (!lineTooLong) {
                            NaabuJsonParser.parseLine(line.toString(StandardCharsets.UTF_8), expected)
                                    .ifPresent(ports::add);
                        }
                        line.reset();
                        lineTooLong = false;
                    } else if (!lineTooLong) {
                        if (line.size() >= MAX_LINE_BYTES) {
                            lineTooLong = true;
                            line.reset();
                        } else {
                            line.write(b);
                        }
                    }
                }
            }
        }
        if (!lineTooLong && line.size() > 0) {
            NaabuJsonParser.parseLine(line.toString(StandardCharsets.UTF_8), expected).ifPresent(ports::add);
        }
        return new StdoutResult(new ArrayList<>(ports), false);
    }

    private static String abbreviate(String stderr) {
        return stderr.length() <= STDERR_IN_MESSAGE_CHARS
                ? stderr
                : "..." + stderr.substring(stderr.length() - STDERR_IN_MESSAGE_CHARS);
    }

    private static String stderrSuffix(String stderr) {
        return stderr.isEmpty() ? " (no stderr output)" : "; stderr: " + stderr;
    }
}
