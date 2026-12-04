package org.freedonia.bloodhound.worker.modules;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.freedonia.bloodhound.worker.modules.common.ServerText;
import org.freedonia.bloodhound.worker.modules.exposure.SecretPatternScanner;

/**
 * Prepares evidence a third-party scanner captured (ZAP's {@code evidence}/{@code param},
 * nuclei's {@code curl-command}/{@code extracted-results}) for storage in a finding. The evidence
 * is kept as captured - a ZAP "Server leaks version information" finding is useless without the
 * Server header it matched - with only these changes:
 *
 * <ol>
 *   <li>Untrusted-text hygiene ({@link ServerText#cleanEvidence}): the scanned server chose this
 *       text, so escape sequences, control characters, NUL, unpaired surrogates and bidi controls
 *       are removed; newlines and non-ASCII text stay.
 *   <li>Recognised credentials ({@link SecretPatternScanner#maskSecrets}): each matched secret is
 *       masked in place and the surrounding text kept, so a curl command keeps its URL and header
 *       names but not its bearer token or cookie values.
 *   <li>Payment card numbers ({@link #maskCardNumbers}).
 *   <li>A length cap per value and an entry cap per list, each marked visibly when applied.
 * </ol>
 *
 * Evidence of a scanner rule whose whole subject is personal data (ZAP's PII alerts) is not kept
 * at all: {@link #personalData} replaces it.
 *
 * <p>Masking runs before the cap, on up to {@link #MAX_INPUT_CHARS} of input, so a credential is
 * not cut in two (and so missed) before it can be recognised; an unterminated private key block
 * is masked to the end of the text for the same reason.
 */
public final class ThirdPartyEvidence {

    /** ZAP's {@code evidence}: the matched substring, usually a header value or short snippet. */
    public static final int MAX_EVIDENCE_CHARS = 2000;

    /** ZAP's {@code param}: a parameter or cookie name, occasionally name and value. */
    public static final int MAX_PARAM_CHARS = 500;

    /** nuclei's {@code curl-command}: URL, headers and any request body. */
    public static final int MAX_CURL_COMMAND_CHARS = 4000;

    /** One entry of nuclei's {@code extracted-results}: a version, token, path or short snippet. */
    public static final int MAX_EXTRACTED_RESULT_CHARS = 1000;

    /** Entries of nuclei's {@code extracted-results} kept per finding, before the "more" marker. */
    public static final int MAX_EXTRACTED_RESULTS = 20;

    /** How much of one raw value is read at all - bounds the cost of cleaning and pattern matching. */
    static final int MAX_INPUT_CHARS = 64 * 1024;

    /**
     * A run of 13-19 digits, optionally grouped by single spaces or dashes, not inside a longer
     * alphanumeric token (a hex hash, a UUID), starting with 2-6: every major card network's
     * range (Visa 4, Mastercard 2/5, Amex/JCB/Diners 3, Discover/UnionPay 6). The leading-digit
     * rule keeps millisecond Unix timestamps (13 digits starting with 1) from being masked as cards
     * one time in ten by the Luhn check alone.
     */
    private static final Pattern CARD_CANDIDATE =
            Pattern.compile("(?<![0-9A-Za-z])[2-6](?:[ -]?[0-9]){12,18}(?![0-9A-Za-z])");

    private ThirdPartyEvidence() {}

    /**
     * Cleans, masks and caps one value. Null, or a value with nothing left after cleaning, yields
     * null so callers can omit the key.
     */
    public static String text(String raw, int maxChars) {
        String clean = ServerText.cleanEvidence(raw, MAX_INPUT_CHARS);
        if (clean.isBlank()) {
            return null;
        }
        return ServerText.capEvidence(maskCardNumbers(SecretPatternScanner.maskSecrets(clean)), maxChars);
    }

    /**
     * {@link #text} for each entry, dropping blanks and entries that end up identical, keeping at
     * most {@code maxEntries}; when more were captured, one last entry says how many were left out.
     */
    public static List<String> list(Collection<String> raw, int maxEntries, int maxChars) {
        Set<String> kept = new LinkedHashSet<>();
        int omitted = 0;
        for (String value : raw) {
            String cleaned = text(value, maxChars);
            if (cleaned == null || kept.contains(cleaned)) {
                continue;
            }
            if (kept.size() < maxEntries) {
                kept.add(cleaned);
            } else {
                omitted++;
            }
        }
        List<String> result = new ArrayList<>(kept);
        if (omitted > 0) {
            result.add("[" + omitted + " more not shown]");
        }
        return result;
    }

    /**
     * For a scanner rule whose subject is personal data: says only that a value was captured and
     * how long it was. Not hashed, unlike the evidence redaction this class replaced: an unsalted
     * hash of a card number or email address can be reversed by trying every candidate.
     */
    public static String personalData(String raw) {
        String clean = ServerText.cleanEvidence(raw, MAX_INPUT_CHARS);
        if (clean.isBlank()) {
            return null;
        }
        return "[personal data masked, " + clean.length() + " chars]";
    }

    /** Masks every Luhn-valid {@link #CARD_CANDIDATE} to its first and last 4 digits. */
    static String maskCardNumbers(String text) {
        Matcher m = CARD_CANDIDATE.matcher(text);
        StringBuilder out = null;
        int pos = 0;
        while (m.find()) {
            String digits = m.group().replaceAll("[ -]", "");
            if (!luhnValid(digits)) {
                continue;
            }
            if (out == null) {
                out = new StringBuilder(text.length());
            }
            out.append(text, pos, m.start())
                    .append(digits, 0, 4)
                    .append('…')
                    .append(digits, digits.length() - 4, digits.length());
            pos = m.end();
        }
        return out == null ? text : out.append(text, pos, text.length()).toString();
    }

    static boolean luhnValid(String digits) {
        int sum = 0;
        boolean doubleIt = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (doubleIt) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            doubleIt = !doubleIt;
        }
        return sum % 10 == 0;
    }
}
