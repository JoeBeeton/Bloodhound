package org.freedonia.bloodhound.worker.modules.common;

/**
 * Reduces text chosen by a scanned server (a banner, a Server header, a certificate subject) to
 * something safe to store in a finding. The server may be hostile, and its text ends up in stored
 * findings (web UI, CSV export, MCP tools).
 */
public final class ServerText {

    /** Ends text that {@link #sanitize} cut short; counted within the cap. */
    public static final String TRUNCATION_MARKER = "...";

    private ServerText() {}

    /**
     * Keeps printable ASCII (0x20-0x7E) only, turns every other character (CR, LF, TAB, ESC, NUL,
     * any non-ASCII) into a space, collapses whitespace runs, trims, and caps the result at
     * {@code maxChars}, ending cut text in {@link #TRUNCATION_MARKER}. Markup such as {@code <}
     * stays: escaping is each output's job. Stops reading once past the cap, so a 1 MB input costs
     * no more than a short one. Null yields the empty string.
     *
     * @param maxChars longer than {@link #TRUNCATION_MARKER}
     */
    public static String sanitize(String raw, int maxChars) {
        if (maxChars <= TRUNCATION_MARKER.length()) {
            throw new IllegalArgumentException("maxChars must exceed the truncation marker's length");
        }
        if (raw == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(Math.min(raw.length(), maxChars + 1));
        boolean pendingSpace = false;
        for (int i = 0; i < raw.length() && out.length() <= maxChars; i++) {
            char c = raw.charAt(i);
            if (c > 0x20 && c <= 0x7E) {
                if (pendingSpace && out.length() > 0) {
                    out.append(' ');
                }
                pendingSpace = false;
                out.append(c);
            } else {
                pendingSpace = true;
            }
        }
        if (out.length() > maxChars) {
            out.setLength(maxChars - TRUNCATION_MARKER.length());
            return out.toString().stripTrailing() + TRUNCATION_MARKER;
        }
        return out.toString();
    }
}
