package org.freedonia.bloodhound.server.findings;

import java.net.URI;
import java.util.Collection;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The hosts a fan-out job actually scanned, so reconciliation only resolves findings on those
 * hosts. Tier 1 fan-out jobs scan the root plus a rotating batch of at most 40 subdomains
 * (ScanRunService#TIER1_SUBDOMAIN_CAP), but were reconciled as if they covered the whole target:
 * every open finding on a host outside the batch was resolved, then re-created as brand new when
 * a later batch reached that host. On prod that churned 130 header/cookie findings on one target
 * in a single run and reset their first-seen dates.
 *
 * <p>The worker reports {@code hostsCovered} - hosts that answered, not just attempted - so an
 * unreachable host's findings are left alone rather than resolved: a timeout says nothing about
 * whether its findings were fixed.
 */
public final class CoveredHosts {

    /**
     * Modules whose findings name the scanned host in affected_asset. DOCUMENT_METADATA also
     * reports hostsCovered but keys findings by document URL, which can live on a different host
     * from the page linking it, so it keeps whole-target reconciliation.
     */
    static final Set<String> HOST_KEYED_MODULES = Set.of("HTTP_HEADERS", "TLS_ANALYSIS", "PORT_SCAN_LIGHT");

    private CoveredHosts() {}

    /** The covered-host set from a job's raw metadata, or null when this module reconciles target-wide. */
    public static Set<String> from(String moduleType, Map<String, Object> rawMetadata) {
        if (!HOST_KEYED_MODULES.contains(moduleType) || rawMetadata == null) {
            return null;
        }
        if (!(rawMetadata.get("hostsCovered") instanceof Collection<?> hosts)) {
            return null; // an older worker that doesn't report it - keep the previous behaviour
        }
        return hosts.stream().map(String::valueOf).map(CoveredHosts::normalise).collect(Collectors.toUnmodifiableSet());
    }

    /**
     * Whether a finding with this affected_asset may be resolved by a job that covered
     * {@code covered}. Assets look like {@code host}, {@code host:443}, {@code host: cookieName},
     * {@code host: TLSv1} or a URL. An asset with no recognisable hostname (a few legacy cookie
     * findings are just the cookie name) stays resolvable, as before.
     */
    public static boolean inScope(String affectedAsset, Set<String> covered) {
        if (covered == null) {
            return true;
        }
        String host = hostOf(affectedAsset);
        return host == null || covered.contains(host);
    }

    static String hostOf(String affectedAsset) {
        if (affectedAsset == null || affectedAsset.isBlank()) {
            return null;
        }
        String asset = affectedAsset.trim();
        String host;
        if (asset.startsWith("http://") || asset.startsWith("https://")) {
            try {
                host = URI.create(asset.replace(" ", "%20")).getHost();
            } catch (IllegalArgumentException e) {
                return null;
            }
        } else {
            int colon = asset.indexOf(':');
            host = colon >= 0 ? asset.substring(0, colon) : asset;
        }
        if (host == null) {
            return null;
        }
        host = normalise(host);
        return host.contains(".") && !host.contains(" ") ? host : null;
    }

    private static String normalise(String host) {
        String h = host.trim().toLowerCase(Locale.ROOT);
        return h.endsWith(".") ? h.substring(0, h.length() - 1) : h;
    }
}
