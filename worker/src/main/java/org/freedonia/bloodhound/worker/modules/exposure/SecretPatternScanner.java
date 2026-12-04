package org.freedonia.bloodhound.worker.modules.exposure;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Greps an already-fetched file body (an exposed .env, .git/config, or AWS
 * credentials file - never a fresh fetch of its own) for live-looking secret
 * patterns, gitleaks-style. Purely regex-based on response bytes the fetcher
 * already downloaded for an unrelated exposure check, so this stays within
 * the Tier 1 passive boundary: no new network calls, no attempt to validate
 * whether a matched key is actually still active.
 *
 * <p>Hand-written rather than pulled from an existing signature database -
 * same reasoning as {@code TechDecisionLogic}'s fingerprints after the
 * Wappalyzer GPLv3 conflict: keep every pattern original, matched against
 * publicly documented credential formats rather than a third party's
 * curated list.
 *
 * <p>Matches are reported by pattern name and a redacted preview only - the
 * full matched string is never placed into a finding's evidence, since
 * findings are persisted (Postgres, UI, exports) and re-displaying a live
 * credential there would just create a second, Bloodhound-controlled place
 * for it to leak from.
 *
 * <p>{@link #maskSecrets} applies the same patterns, plus a few HTTP-only credential shapes, to
 * evidence captured by third-party scanners (ZAP, nuclei): there the text is kept and each matched
 * secret masked in place. {@link #scan} is unaffected by those extra shapes.
 */
public final class SecretPatternScanner {

    public record Match(String patternName, String redactedPreview) {}

    private record NamedPattern(String name, Pattern pattern) {}

    /** Caps how many distinct pattern types get reported per file - this is a signal, not a full leak inventory. */
    private static final int MAX_MATCHES = 10;

    private static final List<NamedPattern> PATTERNS = List.of(
            new NamedPattern("AWS Access Key ID", Pattern.compile("\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b")),
            new NamedPattern(
                    "AWS Secret Access Key",
                    Pattern.compile("(?i)aws_secret_access_key\\s*=\\s*['\"]?(?<secret>[A-Za-z0-9/+=]{40})['\"]?")),
            new NamedPattern(
                    "Private Key Block",
                    Pattern.compile("-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
            new NamedPattern("Slack Token", Pattern.compile("xox[baprs]-[0-9A-Za-z-]{10,}")),
            new NamedPattern("Slack Webhook URL", Pattern.compile("hooks\\.slack\\.com/services/(?<secret>[A-Za-z0-9/]{20,})")),
            new NamedPattern("GitHub Token", Pattern.compile("gh[pousr]_[A-Za-z0-9]{36,}")),
            new NamedPattern("Stripe API Key", Pattern.compile("(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
            new NamedPattern("Google API Key", Pattern.compile("AIza[0-9A-Za-z\\-_]{35}")),
            // The scheme is bounded ({0,20}) where it used to be unbounded (*). A security review
            // measured the unbounded form at 27 seconds on 64 KB of the letter "a", growing with
            // the square of the length: every position in a long run of scheme characters starts
            // an attempt that runs to the end of the run looking for "://" and fails. Bodies up
            // to 1 MB reach this scanner, and regex matching cannot be interrupted, so that was
            // minutes of unstoppable CPU chosen by whoever serves the file. With the bound each
            // attempt gives up after 21 characters. Every real scheme fits with room to spare
            // (the longest in common use with embedded credentials, "mongodb+srv", is 11); a
            // credential URL preceded by a longer run of scheme characters is still found, the
            // match just begins up to 21 characters before the "://" instead of at the run's
            // first letter.
            new NamedPattern(
                    "Credential-Embedded URL",
                    Pattern.compile("[a-zA-Z][a-zA-Z0-9+.-]{0,20}://[^\\s:/@'\"]+:(?<secret>[^\\s:/@'\"]+)@[^\\s'\"]+")),
            new NamedPattern(
                    "Generic High-Entropy Secret Assignment",
                    Pattern.compile(
                            "(?i)(?:secret|token|api[_-]?key|password|passwd)\\b\\s*[:=]\\s*['\"](?<secret>[A-Za-z0-9/+_-]{20,})['\"]")));

    /**
     * The scan patterns whose match is a credential worth masking in place, used by
     * {@link #maskSecrets}. Everything in {@link #PATTERNS} except "Private Key Block", which
     * matches only the BEGIN line (enough to report one, but masking that line would hide what
     * the text is while leaving the key itself in clear) - {@link #PRIVATE_KEY_BLOCK} below masks
     * the whole body instead. Where a pattern has a {@code secret} group, only that group is
     * masked, so "aws_secret_access_key = " or a URL's scheme, user and host stay readable.
     */
    private static final List<NamedPattern> MASKABLE_SCAN_PATTERNS =
            PATTERNS.stream().filter(np -> !np.name().equals("Private Key Block")).toList();

    /**
     * A private key's body, from its BEGIN line to its END line or, for a block cut short by a
     * length cap upstream, to the end of the text. Covers the PEM labels the scan pattern misses
     * ("ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK"). Lazy, but only ever scanned once per
     * BEGIN line: a block without an END line consumes the rest of the text.
     */
    private static final Pattern PRIVATE_KEY_BLOCK = Pattern.compile(
            "-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
                    + "(?<secret>[\\s\\S]+?)(?=-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\\z)");

    /**
     * Credential shapes that only matter in captured HTTP traffic (a curl command, a matched
     * header), used by {@link #maskSecrets} but deliberately not by {@link #scan}: adding them
     * there would change what EXPOSURE_LIVE_SECRET_DETECTED and EXPOSURE_SECRET_IN_PUBLIC_REPO
     * report. Each masks only the value: the header or parameter name stays.
     *
     * <ul>
     *   <li>Authorization / Proxy-Authorization header: the credential after an optional scheme
     *       word (Bearer, Basic, token, ...). The scheme is matched with spaces/tabs only, so a
     *       bare "Authorization:" at the end of a line never swallows the next line.
     *   <li>API-key headers with an unambiguous name (X-API-Key, Api-Key, X-Auth-Token,
     *       X-Access-Token, X-Amz-Security-Token, X-Goog-Api-Key, Private-Token).
     *   <li>URL query or form parameters with an unambiguous credential name (access_token,
     *       id_token, refresh_token, api_key, apikey, client_secret, password, passwd).
     * </ul>
     * Cookie and Set-Cookie values are handled separately ({@link #COOKIE_HEADER},
     * {@link #SET_COOKIE_HEADER}), since one Cookie header carries several values.
     */
    private static final List<Pattern> HTTP_CREDENTIAL_PATTERNS = List.of(
            Pattern.compile("(?i)\\b(?:proxy-)?authorization[\"']?[ \\t]*:[ \\t]*[\"']?"
                    + "(?:[A-Za-z][A-Za-z0-9_-]{0,30}[ \\t]+)?(?<secret>[^\\s'\",;]+)"),
            Pattern.compile("(?i)\\b(?:x-api-key|api-key|apikey|x-auth-token|x-access-token|x-amz-security-token"
                    + "|x-goog-api-key|private-token)[\"']?[ \\t]*:[ \\t]*[\"']?(?<secret>[^\\s'\",;]+)"),
            Pattern.compile("(?i)[?&](?:access_token|id_token|refresh_token|api_key|apikey|client_secret"
                    + "|password|passwd)=(?<secret>[^&\\s'\"#]+)"));

    /** A Cookie request header's value, up to the end of the line or a quote (a curl -H argument). */
    private static final Pattern COOKIE_HEADER =
            Pattern.compile("(?i)(?<!set-)\\bcookie[\"']?[ \\t]*:[ \\t]*(?<value>[^\\r\\n'\"]*)");

    /** One name=value pair inside a Cookie header's value; the value is group 1. */
    private static final Pattern COOKIE_PAIR = Pattern.compile("[^=;\\s]+=([^;]*)");

    /** A Set-Cookie header's cookie value - only the first pair; Path, Domain etc. are attributes. */
    private static final Pattern SET_COOKIE_HEADER =
            Pattern.compile("(?i)\\bset-cookie[\"']?[ \\t]*:[ \\t]*[^=;\\s'\"]+=(?<secret>[^;\\r\\n'\"]*)");

    /** Masked spans at least this long keep their first and last 4 characters; shorter ones keep none. */
    private static final int MIN_LENGTH_FOR_PREVIEW = 24;

    private SecretPatternScanner() {}

    /**
     * Masks every recognised credential in {@code text} in place and leaves the rest as it was:
     * the {@link #PATTERNS} this class scans files for (minus the private-key BEGIN line, see
     * {@link #MASKABLE_SCAN_PATTERNS}), a whole private key block, and the HTTP credential shapes
     * of {@link #HTTP_CREDENTIAL_PATTERNS}, {@link #COOKIE_HEADER} and {@link #SET_COOKIE_HEADER}.
     * Unlike {@link #scan}, every occurrence is masked, not one per pattern.
     *
     * <p>A masked span of {@value #MIN_LENGTH_FOR_PREVIEW} or more characters becomes {@link
     * #redact}'s first-4/last-4 collapse; a shorter one becomes asterisks, since four characters
     * from each end of a 12-character password or Basic credential is most of it. Overlapping
     * matches (an Authorization header carrying a GitHub token) are merged and masked once.
     *
     * <p>Meant for text a scanned server or third-party scanner chose (ZAP/nuclei evidence), so
     * the caller must bound the input's length first: matching cannot be interrupted.
     */
    public static String maskSecrets(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        List<int[]> spans = new ArrayList<>();
        for (NamedPattern np : MASKABLE_SCAN_PATTERNS) {
            addSpans(spans, np.pattern(), text);
        }
        addSpans(spans, PRIVATE_KEY_BLOCK, text);
        for (Pattern p : HTTP_CREDENTIAL_PATTERNS) {
            addSpans(spans, p, text);
        }
        addSpans(spans, SET_COOKIE_HEADER, text);
        Matcher cookie = COOKIE_HEADER.matcher(text);
        while (cookie.find()) {
            int valueStart = cookie.start("value");
            Matcher pair = COOKIE_PAIR.matcher(cookie.group("value"));
            while (pair.find()) {
                addSpan(spans, valueStart + pair.start(1), valueStart + pair.end(1), text);
            }
        }
        if (spans.isEmpty()) {
            return text;
        }
        spans.sort((a, b) -> Integer.compare(a[0], b[0]));
        StringBuilder out = new StringBuilder(text.length());
        int pos = 0;
        int i = 0;
        while (i < spans.size()) {
            int start = spans.get(i)[0];
            int end = spans.get(i)[1];
            for (i++; i < spans.size() && spans.get(i)[0] < end; i++) {
                end = Math.max(end, spans.get(i)[1]);
            }
            out.append(text, pos, start).append(mask(text.substring(start, end)));
            pos = end;
        }
        return out.append(text, pos, text.length()).toString();
    }

    private static void addSpans(List<int[]> spans, Pattern pattern, String text) {
        boolean hasSecretGroup = pattern.namedGroups().containsKey("secret");
        Matcher m = pattern.matcher(text);
        while (m.find()) {
            if (hasSecretGroup) {
                addSpan(spans, m.start("secret"), m.end("secret"), text);
            } else {
                addSpan(spans, m.start(), m.end(), text);
            }
        }
    }

    /** Leading and trailing whitespace stays outside the span, so line structure survives. */
    private static void addSpan(List<int[]> spans, int start, int end, String text) {
        while (start < end && Character.isWhitespace(text.charAt(start))) {
            start++;
        }
        while (end > start && Character.isWhitespace(text.charAt(end - 1))) {
            end--;
        }
        if (start < end) {
            spans.add(new int[] {start, end});
        }
    }

    private static String mask(String secret) {
        return secret.length() >= MIN_LENGTH_FOR_PREVIEW ? redact(secret) : "*".repeat(secret.length());
    }

    public static List<Match> scan(String body) {
        if (body == null || body.isBlank()) {
            return List.of();
        }
        Set<String> seenNames = new LinkedHashSet<>();
        List<Match> matches = new ArrayList<>();
        for (NamedPattern np : PATTERNS) {
            if (matches.size() >= MAX_MATCHES) {
                break;
            }
            Matcher m = np.pattern().matcher(body);
            if (m.find() && seenNames.add(np.name())) {
                matches.add(new Match(np.name(), redact(m.group())));
            }
        }
        return matches;
    }

    static String redact(String raw) {
        if (raw.length() <= 8) {
            return "*".repeat(raw.length());
        }
        return raw.substring(0, 4) + "\u2026" + raw.substring(raw.length() - 4);
    }
}
