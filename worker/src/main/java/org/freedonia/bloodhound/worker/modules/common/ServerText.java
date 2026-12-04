package org.freedonia.bloodhound.worker.modules.common;

/**
 * Reduces text chosen by a scanned server (a banner, a Server header, a certificate subject) to
 * something safe to store in a finding. The server may be hostile, and its text ends up in stored
 * findings (web UI, CSV export, MCP tools).
 *
 * <p>Two strengths. {@link #sanitize} is for one-line labels (banners, names): printable ASCII on
 * one line. {@link #cleanEvidence} and {@link #capEvidence} are for evidence a third-party scanner
 * captured (a ZAP match, a nuclei extraction or curl command), where newlines and non-ASCII text
 * are often the content itself - a multi-line snippet, a localised error page - so only what
 * cannot be displayed or stored safely is removed.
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

    /** Ends evidence that {@link #capEvidence} cut short; counted within the cap. */
    public static final String EVIDENCE_TRUNCATION_MARKER = " ...[truncated]";

    /**
     * Keeps evidence text as captured except for what is unsafe to store or display: ANSI/VT
     * escape sequences (CSI, OSC, and two-character ESC sequences, including the C1 CSI 0x9B) are
     * removed whole; every other C0/C1 control character, DEL, NUL, unpaired surrogate and
     * noncharacter (U+FFFE/U+FFFF) is dropped; bidirectional embedding/override/isolate/mark
     * characters are dropped, so text cannot render reordered in the UI. Newlines are kept and
     * normalised to LF (CRLF, lone CR, NEL, U+2028, U+2029); tabs are kept. Everything else,
     * non-ASCII included, is kept. Whitespace is neither collapsed nor trimmed.
     *
     * <p>Reads at most {@code maxInputChars} of {@code raw}, so cost is bounded however long the
     * input; the caller caps the result with {@link #capEvidence} (after any masking, so a
     * credential is never cut in half before it can be recognised). Null yields the empty string.
     */
    public static String cleanEvidence(String raw, int maxInputChars) {
        if (raw == null) {
            return "";
        }
        int limit = Math.min(raw.length(), maxInputChars);
        StringBuilder out = new StringBuilder(limit);
        int i = 0;
        while (i < limit) {
            char c = raw.charAt(i);
            if (c == 0x1B) {
                i = skipEscapeSequence(raw, i + 1, limit);
                continue;
            }
            if (c == 0x9B) {
                i = skipCsi(raw, i + 1, limit);
                continue;
            }
            if (c == '\r') {
                out.append('\n');
                i += (i + 1 < limit && raw.charAt(i + 1) == '\n') ? 2 : 1;
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < limit && Character.isLowSurrogate(raw.charAt(i + 1))) {
                    out.append(c).append(raw.charAt(i + 1));
                    i += 2;
                } else {
                    i++;
                }
                continue;
            }
            if (c == '\n' || c == 0x85 || c == 0x2028 || c == 0x2029) {
                out.append('\n');
            } else if (c == '\t' || !droppedFromEvidence(c)) {
                out.append(c);
            }
            i++;
        }
        return out.toString();
    }

    /**
     * Caps evidence at {@code maxChars}, ending cut text in {@link #EVIDENCE_TRUNCATION_MARKER}
     * and never splitting a surrogate pair. Null stays null.
     *
     * @param maxChars longer than {@link #EVIDENCE_TRUNCATION_MARKER}
     */
    public static String capEvidence(String text, int maxChars) {
        if (maxChars <= EVIDENCE_TRUNCATION_MARKER.length()) {
            throw new IllegalArgumentException("maxChars must exceed the truncation marker's length");
        }
        if (text == null || text.length() <= maxChars) {
            return text;
        }
        int cut = maxChars - EVIDENCE_TRUNCATION_MARKER.length();
        if (Character.isHighSurrogate(text.charAt(cut - 1))) {
            cut--;
        }
        return text.substring(0, cut) + EVIDENCE_TRUNCATION_MARKER;
    }

    private static boolean droppedFromEvidence(char c) {
        return c < 0x20
                || (c >= 0x7F && c <= 0x9F)
                || Character.isLowSurrogate(c)
                || c == 0xFFFE
                || c == 0xFFFF
                || c == 0x061C
                || c == 0x200E
                || c == 0x200F
                || (c >= 0x202A && c <= 0x202E)
                || (c >= 0x2066 && c <= 0x2069);
    }

    /** {@code i} is just past an ESC; returns the index just past the whole sequence. */
    private static int skipEscapeSequence(String raw, int i, int limit) {
        if (i >= limit) {
            return i;
        }
        char next = raw.charAt(i);
        if (next == '[') {
            return skipCsi(raw, i + 1, limit);
        }
        if (next == ']' || next == 'P' || next == '_' || next == '^' || next == 'X') {
            // OSC, DCS, APC, PM, SOS: a string ended by BEL or ST (ESC backslash). An unterminated
            // one runs to the end of the input, as a terminal would swallow it.
            for (int j = i + 1; j < limit; j++) {
                char d = raw.charAt(j);
                if (d == 0x07) {
                    return j + 1;
                }
                if (d == 0x1B && j + 1 < limit && raw.charAt(j + 1) == '\\') {
                    return j + 2;
                }
            }
            return limit;
        }
        // Any other escape (ESC 7, ESC c, ESC M, ...): drop the byte that follows ESC too. A charset
        // designation (ESC ( B) leaves its last byte behind as plain text, which is harmless.
        return (next >= 0x20 && next <= 0x7E) ? i + 1 : i;
    }

    /** {@code i} is just past the CSI introducer; skips parameter and intermediate bytes and the final byte. */
    private static int skipCsi(String raw, int i, int limit) {
        while (i < limit && raw.charAt(i) >= 0x20 && raw.charAt(i) <= 0x3F) {
            i++;
        }
        return (i < limit && raw.charAt(i) >= 0x40 && raw.charAt(i) <= 0x7E) ? i + 1 : i;
    }
}
