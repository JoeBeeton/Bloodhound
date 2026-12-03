package org.freedonia.bloodhound.worker.modules.subdomain;

import java.io.IOException;
import java.io.OutputStream;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.freedonia.bloodhound.common.net.SafeHttpGet;
import org.freedonia.bloodhound.worker.modules.SensitiveEnvironment;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Shared process-invocation plumbing for CLI-backed passive subdomain
 * sources (subfinder today; amass or others could follow the same shape).
 * Mirrors the hard-timeout / concurrent-stderr-drain pattern this codebase's
 * other subprocess-invoking modules use, to avoid the exact pipe-buffer
 * deadlock class those had to find and fix. A missing, timed-out or failed
 * binary throws, like CrtShSource's failed fetch: SubdomainEnumModule still
 * carries on with the other sources (one flaky CLI tool doesn't fail the scan),
 * but names this one as failed. It used to return an empty list - "found
 * nothing" - which made every hostname only this tool knew about vanish from
 * the run, so central-server auto-resolved their open stale-subdomain findings
 * and re-created them on the next good run.
 */
public abstract class ExternalCliSubdomainSource implements SubdomainSource {

    private static final Logger log = LoggerFactory.getLogger(ExternalCliSubdomainSource.class);
    private static final long HARD_TIMEOUT_SECONDS = 75;

    /**
     * A security review found this had the same two bugs already fixed elsewhere this session
     * (Zgrab2Fetcher, NucleiFetcher, NaabuFetcher): readAll() had no size cap at all, AND it ran
     * BEFORE process.waitFor(HARD_TIMEOUT_SECONDS) - a subfinder (or future CLI source) child
     * process hung without closing stdout blocked this forever, and the "hard timeout" never got
     * a chance to run. Same watchdog fix: a shared daemon ScheduledExecutorService force-destroys
     * the process after the deadline, which (unlike Thread.interrupt()) reliably unblocks a
     * thread stuck reading its stdout pipe.
     */
    private static final int MAX_OUTPUT_BYTES = 5_000_000;

    private static final ScheduledExecutorService WATCHDOG = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread thread = new Thread(r, "external-cli-subdomain-watchdog");
        thread.setDaemon(true);
        return thread;
    });

    protected abstract List<String> command(String rootDomain);

    /**
     * @param rootDomain the same value passed to {@link #command(String)} for this call - most
     *     sources' output is already scoped to the queried domain and can ignore this (see
     *     SubfinderCliSource), but a crawler-backed source (see KatanaCliSource) reports every
     *     URL it fetches, in-scope or not, and needs this to filter its own results back down to
     *     the queried domain.
     */
    protected abstract List<String> parseOutput(String stdout, String rootDomain);

    /**
     * Hook for a source that dials {@code rootDomain} itself (katana) to refuse before the
     * process ever starts, when the apex resolves somewhere unsafe right now - a target's
     * creation-time hostname check is not enough on its own, since DNS is attacker-influenced and
     * can point elsewhere by scan time (rebinding). Default no-op: a purely passive/API-backed
     * source (subfinder) never connects to {@code rootDomain} itself, so it has nothing to check.
     */
    protected boolean isUnsafeToScan(String rootDomain) {
        return false;
    }

    /**
     * @throws IOException when the tool could not produce a result this run (missing binary,
     *     hard timeout, non-zero exit with no output, interrupted) - see the class javadoc. A
     *     domain refused by {@link #isUnsafeToScan} is a deliberate, stable "nothing to report"
     *     and returns an empty list instead.
     */
    @Override
    public List<String> discover(String rootDomain) throws IOException {
        if (isUnsafeToScan(rootDomain)) {
            log.warn("{} skipped for {} - resolves to a private/loopback/reserved address", sourceName(), rootDomain);
            return List.of();
        }
        List<String> command = command(rootDomain);
        Process process = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            SensitiveEnvironment.scrub(pb.environment());
            process = pb.start();
            // ProcessBuilder leaves the child's stdin as an open pipe by default - nothing
            // written, never closed. Found live: katana (added as a source after this class was
            // written) checks stdin for additional piped target URLs and blocks reading it
            // when given exactly that kind of pipe, completely ignoring its own -ct
            // wall-clock budget and running into this class's much blunter 75s force-kill
            // instead - reproduced directly (an open/unwritten/unclosed pipe as stdin hangs
            // past even a 30s outer timeout; /dev/null or an explicitly closed stdin both exit
            // clean and on-budget). Closing this immediately sends the child EOF right away,
            // matching how it behaves with no piped input at all - safe unconditionally, since
            // no source here is meant to feed a subprocess anything via stdin in the first place.
            process.getOutputStream().close();
            final Process started = process;
            Thread stderrDrain = new Thread(() -> {
                try {
                    started.getErrorStream().transferTo(OutputStream.nullOutputStream());
                } catch (IOException ignored) {
                    // nothing in stderr is needed for parsing; discard.
                }
            });
            stderrDrain.setDaemon(true);
            stderrDrain.start();

            AtomicBoolean timedOut = new AtomicBoolean(false);
            ScheduledFuture<?> deadline = WATCHDOG.schedule(
                    () -> {
                        timedOut.set(true);
                        started.destroyForcibly();
                    },
                    HARD_TIMEOUT_SECONDS,
                    TimeUnit.SECONDS);
            String stdout;
            try {
                stdout = SafeHttpGet.readCappedUtf8(process.getInputStream(), MAX_OUTPUT_BYTES);
            } finally {
                deadline.cancel(false);
            }
            // Reap only - by this point the process has either finished naturally or been
            // force-destroyed by the watchdog above, so this should return near-instantly; the
            // explicit reaped check (not just timedOut) guards the exitValue() call below, which
            // throws IllegalThreadStateException on a still-alive process.
            boolean reaped = process.waitFor(2, TimeUnit.SECONDS);
            if (timedOut.get() || !reaped) {
                throw new IOException(sourceName() + " timed out after " + HARD_TIMEOUT_SECONDS + "s for " + rootDomain);
            }
            if (process.exitValue() != 0 && stdout.isBlank()) {
                throw new IOException(sourceName() + " exited " + process.exitValue() + " with no output for " + rootDomain);
            }
            return parseOutput(stdout, rootDomain);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(sourceName() + " interrupted for " + rootDomain, e);
        } finally {
            if (process != null && process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }
}
