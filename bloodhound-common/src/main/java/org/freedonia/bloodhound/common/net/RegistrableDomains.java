package org.freedonia.bloodhound.common.net;

import com.google.common.net.InetAddresses;
import com.google.common.net.InternetDomainName;
import java.net.IDN;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Where a hostname sits relative to the Public Suffix List - the one shared answer to "which
 * domain does this target belong to". Targets are not guaranteed to be registrable domains:
 * HostnamePattern accepts {@code app.example.com} (a legitimate target), and a registrable
 * domain can sit under a multi-label suffix ({@code example.co.uk}). Rules that assumed
 * target == registrable domain (DMARC, CAA, DNSSEC, WHOIS, typosquat stems...) need one of the
 * two answers below instead of a last-dot split.
 *
 * <p>Two answers, because the PSL has two sections that mean different things:
 * <ul>
 *   <li>{@link #registrableDomain} uses the ICANN section only - the name actually bought from a
 *       registry. {@code foo.github.io} -> {@code github.io}. Right for WHOIS/RDAP (that is the
 *       registration that exists) and for the upper bound of a DNS tree climb (a CA honours a
 *       CAA record at {@code github.io} for {@code foo.github.io}; a registry suffix like
 *       {@code co.uk} is never climbed into).
 *   <li>{@link #organizationalDomain} uses ICANN + PRIVATE sections - the boundary of who
 *       <em>controls</em> the name. {@code foo.github.io} -> {@code foo.github.io}, because
 *       {@code github.io} belongs to a different organisation than a customer on
 *       {@code foo.github.io}. Right for DMARC policy inheritance (RFC 7489 3.2 uses the PSL to
 *       find the organizational domain; crossing a private suffix would hand the customer another
 *       organisation's mail policy) and for the brand label typosquat/bucket/app-store searches
 *       permute ({@code foo}, not {@code github}).
 * </ul>
 *
 * <p>Data source: Guava's {@link InternetDomainName}, which embeds a compiled snapshot of the PSL
 * (MPL-2.0 data inside an Apache-2.0 library) fixed at the Guava release - a newly added suffix
 * is unknown until the Guava version is bumped. A name under no known suffix gets the PSL
 * algorithm's own default rule ({@code *}: the last label is the suffix), so an unlisted TLD still
 * yields "last two labels" rather than nothing.
 *
 * <p>Every result is lowercase ASCII (punycode for IDNs), without a trailing dot - the form DNS
 * queries and finding assets use. IP literals, a hostname that is itself a public suffix, and
 * anything unparseable give {@link Optional#empty()}: callers fall back to the hostname itself
 * (i.e. the old behaviour) rather than guessing.
 */
public final class RegistrableDomains {

    private RegistrableDomains() {}

    /** The ICANN-section registrable domain (eTLD+1) of {@code host} - see the class javadoc. */
    public static Optional<String> registrableDomain(String host) {
        return parse(host).flatMap(name -> {
            if (name.isUnderRegistrySuffix()) {
                return Optional.of(name.topDomainUnderRegistrySuffix().toString());
            }
            if (name.isRegistrySuffix() || name.hasRegistrySuffix()) {
                // Itself a registry suffix ("co.uk"), or a wildcard-rule edge Guava declines to split.
                return Optional.empty();
            }
            return defaultRule(name);
        });
    }

    /**
     * The organizational domain of {@code host} per the full list, private section included - see
     * the class javadoc for why that differs from {@link #registrableDomain} on platform suffixes.
     */
    public static Optional<String> organizationalDomain(String host) {
        return parse(host).flatMap(name -> {
            if (name.isUnderPublicSuffix()) {
                return Optional.of(name.topPrivateDomain().toString());
            }
            if (name.isPublicSuffix() || name.hasPublicSuffix()) {
                return Optional.empty();
            }
            return defaultRule(name);
        });
    }

    /**
     * True when {@code host} sits at or under a PRIVATE-section suffix ({@code foo.github.io},
     * {@code bucket.s3.amazonaws.com}): the ICANN registrable domain then belongs to the platform
     * operator, not to whoever controls {@code host}.
     */
    public static boolean isUnderPrivateSuffix(String host) {
        Optional<String> registrable = registrableDomain(host);
        Optional<String> organizational = organizationalDomain(host);
        return registrable.isPresent() && !organizational.equals(registrable);
    }

    /**
     * The organizational domain split into its own label and the suffix under it:
     * {@code app.example.co.uk} -> ({@code example}, {@code co.uk}). The label is what a brand
     * permutation (typosquat, bucket name, app-store search) should vary, with the suffix kept
     * intact.
     */
    public static Optional<Split> organizationalSplit(String host) {
        return organizationalDomain(host).map(org -> {
            int dot = org.indexOf('.');
            return new Split(org.substring(0, dot), org.substring(dot + 1));
        });
    }

    /** An organizational domain as label + public suffix - see {@link #organizationalSplit}. */
    public record Split(String label, String suffix) {
        public String domain() {
            return label + "." + suffix;
        }
    }

    /**
     * {@code host} and each parent up to and including {@code ancestor}, nearest first:
     * ({@code a.b.example.com}, {@code example.com}) -> [a.b.example.com, b.example.com,
     * example.com]. Just [{@code host}] when {@code ancestor} is not actually an ancestor (or is
     * null), so a tree climb with no known upper bound degrades to the single exact-name lookup.
     */
    public static List<String> selfAndAncestors(String host, String ancestor) {
        String h = normalize(host);
        List<String> names = new ArrayList<>();
        names.add(h);
        if (ancestor == null) {
            return names;
        }
        String stop = normalize(ancestor);
        if (h.equals(stop) || !h.endsWith("." + stop)) {
            return names;
        }
        String current = h;
        while (!current.equals(stop)) {
            current = current.substring(current.indexOf('.') + 1);
            names.add(current);
        }
        return names;
    }

    /** Lowercase ASCII, no trailing dot - the comparison form; unparseable IDNs are left as lowercased input. */
    public static String normalize(String host) {
        String h = host.trim();
        if (h.endsWith(".")) {
            h = h.substring(0, h.length() - 1);
        }
        try {
            h = IDN.toASCII(h, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            // Leave as-is: parse() rejects it, selfAndAncestors still works on the raw labels.
        }
        return h.toLowerCase(Locale.ROOT);
    }

    private static Optional<InternetDomainName> parse(String host) {
        if (host == null || host.isBlank()) {
            return Optional.empty();
        }
        String h = host.trim();
        if (h.startsWith("[") || InetAddresses.isInetAddress(h) || SafeAddressValidator.endsInANumber(h)) {
            return Optional.empty();
        }
        String ascii = normalize(h);
        if (!InternetDomainName.isValid(ascii)) {
            return Optional.empty();
        }
        return Optional.of(InternetDomainName.from(ascii));
    }

    /** The PSL's implicit "*" rule for a name under no listed suffix: last label is the suffix. */
    private static Optional<String> defaultRule(InternetDomainName name) {
        List<String> parts = name.parts();
        if (parts.size() < 2) {
            return Optional.empty();
        }
        return Optional.of(parts.get(parts.size() - 2) + "." + parts.get(parts.size() - 1));
    }
}
