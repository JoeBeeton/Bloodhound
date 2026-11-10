package org.freedonia.bloodhound.worker.modules.common;

import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code while (matcher.find())} for patterns of the shape {@code <tag\b[^>]*...} (pull an
 * attribute out of an HTML tag), in time linear in the document instead of quadratic - and with
 * exactly the same matches, in the same order.
 *
 * <p>The problem with the plain loop: for {@code <script\b[^>]*\bsrc\s*=...}, every
 * {@code <script} in the page is a place the regex engine starts an attempt, and each attempt's
 * {@code [^>]*} runs forward to the next {@code >} - or, if there isn't one, to the end of the
 * document - before backtracking all the way back. A page consisting of {@code <script } repeated
 * and no {@code >} at all makes every one of those attempts walk the rest of the page: 300 KB
 * (the homepage cap) is ~40,000 attempts of ~150,000 characters each, tens of seconds of CPU.
 * A security review flagged this class of regex because matching cannot be interrupted - the
 * thread ignores {@code Future.cancel(true)} and the per-job deadline's interrupt alike, so a
 * page like that left the worker with no way to stop short of exiting the process. The page is
 * whatever the scanned host chooses to serve.
 *
 * <p>Why bounding the quantifier ({@code [^>]{0,N}}) was not the fix here, as it was for the
 * version-string patterns in TechDecisionLogic: any N small enough to make the worst case fast
 * would also stop matching real tags that carry a long attribute (inline data, an integrity
 * hash, a big {@code data-*} blob) ahead of {@code src}. This keeps the pattern as it was and
 * removes the redundant work instead, using one fact about patterns of this shape: if an attempt
 * starting at one {@code <tag} fails, every attempt starting at a later {@code <tag} that comes
 * before the next {@code >} must fail too. (Had the later one matched, the earlier one's
 * {@code [^>]*} could have skipped ahead over the same {@code >}-free text and matched in the
 * same place.) So after a failed attempt the scan resumes after that {@code >} rather than at
 * the next character, and each stretch of the document is walked by at most one failed attempt.
 * {@code LinearTagScanTest} checks the "same matches" claim against the plain loop on random
 * and hand-written input, and the timing on the adversarial page.
 */
public final class LinearTagScan {

    private LinearTagScan() {}

    /**
     * @param tagOpen matches just the start of a candidate tag, e.g. {@code (?i)<script\b} -
     *     must be exactly the prefix {@code whole} begins with
     * @param whole the full pattern, which must have the form {@code tagOpen + "[^>]*" + rest}:
     *     the skip described in the class javadoc is only valid for that shape
     * @param onMatch called with the matcher positioned on each match, as the body of a
     *     {@code while (matcher.find())} loop would be; return false to stop early
     */
    public static void forEachMatch(Pattern tagOpen, Pattern whole, CharSequence html, Predicate<Matcher> onMatch) {
        Matcher candidate = tagOpen.matcher(html);
        Matcher full = whole.matcher(html);
        // Transparent bounds: with a region set, lookbehind-ish constructs (\b) still see the
        // characters before the region start, exactly as an unbounded find() would.
        full.useTransparentBounds(true);
        int length = html.length();
        int from = 0;
        while (from <= length && candidate.find(from)) {
            int tagStart = candidate.start();
            full.region(tagStart, length);
            if (full.lookingAt()) {
                if (!onMatch.test(full)) {
                    return;
                }
                // find() resumes where the previous match ended; so does this. A match of this
                // shape is never empty, so progress is guaranteed.
                from = full.end();
            } else {
                int tagEnd = indexOf(html, '>', candidate.end());
                if (tagEnd < 0) {
                    return;
                }
                from = tagEnd + 1;
            }
        }
    }

    private static int indexOf(CharSequence text, char wanted, int from) {
        if (text instanceof String string) {
            return string.indexOf(wanted, from);
        }
        for (int i = from; i < text.length(); i++) {
            if (text.charAt(i) == wanted) {
                return i;
            }
        }
        return -1;
    }
}
