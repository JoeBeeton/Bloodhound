package org.freedonia.bloodhound.worker.modules.portscan;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * Bounded capture of a subprocess's stderr: keeps only the last {@code capacity} bytes, so a
 * chatty or hostile child cannot grow this without limit, while the final fatal line (always the
 * last thing a CLI tool writes before exiting) survives. Same shape as NucleiFetcher's private
 * tail; {@link #text()} additionally strips ANSI escapes and other control characters, because
 * the result is shown to people in a job's error_detail and a scanner's stderr can echo text that
 * came from the scanned host.
 */
final class StderrTail {

    private static final Pattern ANSI_ESCAPE = Pattern.compile("\u001B\\[[0-9;?]*[ -/]*[@-~]");
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cc}&&[^\\n\\t]]");

    private final byte[] ring;
    private long written = 0;

    StderrTail(int capacity) {
        this.ring = new byte[capacity];
    }

    /** Reads until EOF. Run on its own thread; call {@link #text()} only after joining it. */
    void drain(InputStream stderr) throws IOException {
        byte[] buf = new byte[1024];
        int n;
        while ((n = stderr.read(buf)) != -1) {
            for (int i = 0; i < n; i++) {
                ring[(int) (written++ % ring.length)] = buf[i];
            }
        }
    }

    /** The captured tail, decoded as UTF-8, escapes and control characters removed, stripped. */
    String text() {
        int len = (int) Math.min(written, ring.length);
        int start = written > ring.length ? (int) (written % ring.length) : 0;
        ByteArrayOutputStream out = new ByteArrayOutputStream(len);
        for (int i = 0; i < len; i++) {
            out.write(ring[(start + i) % ring.length]);
        }
        return sanitise(out.toString(StandardCharsets.UTF_8));
    }

    static String sanitise(String raw) {
        String noAnsi = ANSI_ESCAPE.matcher(raw).replaceAll("");
        return CONTROL.matcher(noAnsi).replaceAll("").strip();
    }
}
