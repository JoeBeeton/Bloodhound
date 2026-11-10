package org.freedonia.bloodhound.server.target;

import java.util.regex.Pattern;

/**
 * The one hostname-shape check this codebase uses at target/subdomain creation - a single shared
 * constant so {@link org.freedonia.bloodhound.server.target.dto.CreateTargetRequest}'s bean
 * validation, {@link TargetController}'s own imperative bulk-create check, and {@link
 * org.freedonia.bloodhound.server.subdomain.SubdomainController}'s manual-add check can never
 * drift from each other the way a security review found the last two already had: {@code
 * SubdomainController#add} accepted any string that merely equalled or ended with the target's
 * root domain, with no check that it was a well-formed hostname at all. {@code
 * SafeAddressValidator#requireSafeIfResolvable} treats "does not resolve" as safe, so a crafted
 * value like {@code central-server#.example.com} (where {@code URI} parses the host as just
 * {@code central-server}, dropping everything from {@code #} on as a fragment) slipped straight
 * through that guard and into a URL built from the raw string.
 */
public final class HostnamePattern {

    /**
     * The leading negative lookahead rejects any value whose final label is all digits, or a
     * {@code 0x}-prefixed hex number (the WHATWG URL Standard's "ends in a number" rule, mirrored
     * worker-side by {@code SafeAddressValidator#endsInANumber}). Without it, {@code 012.0.0.5}
     * and {@code 0x7f.1} both matched the label grammar below. Browsers and libc parse such a host
     * as an IPv4 address with octal/hex parts ({@code 012.0.0.5} is 10.0.0.5, {@code 0x7f.1} is
     * 127.0.0.1), while Java reads the first as the public 12.0.0.5 and the second as a DNS name
     * that does not resolve - so the creation-time SSRF check and the program that eventually
     * connects (the screenshot sidecar's Chromium) disagreed about where the target was. No real
     * public suffix is numeric, so nothing legitimate is lost; numeric labels anywhere else
     * ({@code 123.example.com}, {@code 10.0.0.1.example.com}) are still accepted.
     */
    public static final String REGEX =
            "^(?!.*\\.(?:[0-9]+|0[xX][0-9A-Fa-f]*)$)"
                    + "[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$";

    public static final Pattern PATTERN = Pattern.compile(REGEX);

    private HostnamePattern() {}
}
