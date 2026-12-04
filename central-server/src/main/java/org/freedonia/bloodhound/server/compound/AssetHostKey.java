package org.freedonia.bloodhound.server.compound;

import java.util.Locale;

/**
 * Maps a finding's free-form {@code affected_asset} string to the lowercase hostname it is about,
 * so CompoundRiskEngine can join findings that different modules report about the same host in
 * different shapes. Pure string handling, no DNS.
 *
 * <p>Shapes the worker modules actually emit (see their decision-logic classes):
 * <ul>
 *   <li>{@code host} - path-based exposure probes, TLS cert/HSTS and header rules</li>
 *   <li>{@code host (label)} - one finding per label on the same host: TECH_* ({@code host (nginx)}),
 *       breach ({@code domain (BreachName)}), botnet ({@code host (192.0.2.1)}), leaked-secret files</li>
 *   <li>{@code host:port} - alt-port exposure probes (Docker on 2375, Redis on 6379, ...) and port rules</li>
 *   <li>{@code host: suffix} - TLS_WEAK_PROTOCOL_SUPPORTED ({@code host: TLSv1}), cookie rules ({@code host: sid})</li>
 *   <li>{@code _dmarc.host}, {@code selector._domainkey.host} - DNS posture records</li>
 *   <li>full URLs - NUCLEI_*, ZAP_*, EXPOSURE_JS_SOURCE_MAP</li>
 * </ul>
 * An asset that names some other host entirely (a third-party nameserver, a typosquat domain)
 * just normalises to that host - it then sits under its own key and joins nothing, which is the
 * right outcome.
 */
public final class AssetHostKey {

    private AssetHostKey() {}

    /** The lowercase hostname (or IP literal, without brackets) {@code asset} is about; "" for null/blank. */
    public static String host(String asset) {
        return stripDnsRecordPrefix(parse(asset).host());
    }

    /**
     * The lowercase hostname (or IP literal) {@code asset} literally names, without
     * {@link #host}'s folding of DNS-record owner names ({@code _dmarc.host},
     * {@code selector._domainkey.host}) onto the host beneath them; "" for null/blank. For callers
     * that need "is this finding about exactly this name" rather than CompoundRiskEngine's "which
     * host does this finding belong with" - see findings.DeadHostFindings.
     */
    public static String literalHost(String asset) {
        return parse(asset).host();
    }

    /**
     * The explicit port in {@code asset}, or null when there is none. A URL without an explicit
     * port returns null rather than its scheme's default: callers use this to recognise one
     * specific service port, and guessing 443 for every https:// URL would only blur that.
     */
    public static Integer port(String asset) {
        return parse(asset).port();
    }

    private record Parsed(String host, Integer port) {}

    private static Parsed parse(String asset) {
        if (asset == null) {
            return new Parsed("", null);
        }
        String s = asset.trim();
        int scheme = s.indexOf("://");
        if (scheme >= 0) {
            s = s.substring(scheme + 3);
            s = cutAtFirst(s, "/?#");
            // userinfo (user:pass@) comes before the host; the last '@' ends it.
            int at = s.lastIndexOf('@');
            if (at >= 0) {
                s = s.substring(at + 1);
            }
        } else {
            // "host: TLSv1" / "host: sessionid" - the suffix after the space isn't part of the
            // host. Neither a hostname nor an IPv6 literal ever contains whitespace, so cutting at
            // the first whitespace is safe for every shape, IPv6 included ("2001:db8::1: TLSv1").
            String beforeSuffix = cutAtFirst(s, " \t");
            boolean hadSuffix = beforeSuffix.length() < s.length();
            s = cutAtFirst(beforeSuffix, "/?#");
            // Only the "host: suffix" separator's own colon is dropped: a bare IPv6 literal such
            // as "2001:db8::" legitimately ends in one.
            if (hadSuffix && s.endsWith(":")) {
                s = s.substring(0, s.length() - 1);
            }
        }

        String host;
        Integer port = null;
        if (s.startsWith("[")) {
            int close = s.indexOf(']');
            host = close > 0 ? s.substring(1, close) : s.substring(1);
            if (close > 0 && close + 1 < s.length() && s.charAt(close + 1) == ':') {
                port = parsePort(s.substring(close + 2));
            }
        } else {
            int first = s.indexOf(':');
            if (first >= 0 && first == s.lastIndexOf(':')) {
                host = s.substring(0, first);
                port = parsePort(s.substring(first + 1));
            } else {
                // No colon, or two or more: a bare IPv6 literal has no room for an unbracketed
                // port, so the whole string is the address.
                host = s;
            }
        }

        host = host.toLowerCase(Locale.ROOT);
        if (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        return new Parsed(host, port);
    }

    /**
     * DMARC/DKIM/MTA-STS/TLS-RPT findings are reported against the record's own owner name, but
     * the record is a property of the host underneath it.
     */
    private static String stripDnsRecordPrefix(String host) {
        int dkim = host.indexOf("._domainkey.");
        if (dkim >= 0) {
            return host.substring(dkim + "._domainkey.".length());
        }
        for (String prefix : new String[] {"_dmarc.", "_mta-sts.", "_smtp._tls."}) {
            if (host.startsWith(prefix) && host.length() > prefix.length()) {
                return host.substring(prefix.length());
            }
        }
        return host;
    }

    private static String cutAtFirst(String s, String delimiters) {
        for (int i = 0; i < s.length(); i++) {
            if (delimiters.indexOf(s.charAt(i)) >= 0) {
                return s.substring(0, i);
            }
        }
        return s;
    }

    private static Integer parsePort(String s) {
        if (s.isEmpty() || s.length() > 5 || !s.chars().allMatch(Character::isDigit)) {
            return null;
        }
        int port = Integer.parseInt(s);
        return port > 0 && port <= 65535 ? port : null;
    }
}
