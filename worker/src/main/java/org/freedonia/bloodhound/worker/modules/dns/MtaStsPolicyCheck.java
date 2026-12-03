package org.freedonia.bloodhound.worker.modules.dns;

import java.net.http.HttpTimeoutException;
import java.security.cert.CertificateException;
import java.util.regex.Pattern;
import org.freedonia.bloodhound.common.net.SafeHttpGet;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup;

/**
 * Pure classification of the MTA-STS policy fetch ({@code https://mta-sts.<domain>/.well-known/mta-sts.txt})
 * into VALID / ABSENT / UNKNOWN - the decision half of DnsRecordFetcher's policy probe, which used
 * to read every failure, a timeout included, as "policy missing", and every 2xx, whatever its
 * body, as "policy present".
 *
 * <p>The line drawn: ABSENT means a sending mail server, doing what RFC 8461 tells it to, would
 * also end up with no policy - so EMAIL_MTA_STS_MISSING is true. UNKNOWN means this worker could
 * not tell (the failure says more about the path between here and there than about the domain),
 * so the rule is skipped for the run.
 *
 * <ul>
 *   <li>Policy host does not resolve (NXDOMAIN/NODATA on both A and AAAA, from a resolver that
 *       answered): ABSENT. Its lookup failing: UNKNOWN.
 *   <li>404/410 and every other 4xx except 429: ABSENT - the server answered and declined.
 *   <li>3xx: ABSENT. RFC 8461 3.3 forbids following redirects for the policy fetch, so a policy
 *       behind one is not a policy any sender will apply.
 *   <li>2xx with no {@code version: STSv1} line in the first {@link #MAX_POLICY_PREFIX_BYTES}
 *       bytes: ABSENT. A parked-domain landing page or a catch-all CMS route answers 200 to any
 *       path; RFC 8461 3.2 makes the version field mandatory, and a sender rejects a policy
 *       without it.
 *   <li>Certificate validation failure: ABSENT. RFC 8461 3.3 requires a certificate valid for the
 *       policy host, so every compliant sender fails exactly the same way - this is the classic
 *       real-world MTA-STS misconfiguration (an expired or mismatched certificate on the mta-sts
 *       host), not a measurement problem.
 *   <li>Timeout, connection refused/reset, other TLS failures, 5xx, 429, or our own SSRF guard
 *       refusing the address: UNKNOWN. These are transient or vantage-point dependent.
 * </ul>
 */
public final class MtaStsPolicyCheck {

    /** RFC 8461 policies are a handful of short lines; the version field is in the first few bytes of any real one. */
    static final int MAX_POLICY_PREFIX_BYTES = 4096;

    private static final Pattern STS_V1_VERSION =
            Pattern.compile("(?im)^\\s*version\\s*:\\s*STSv1\\s*$");

    public enum Status {
        VALID,
        ABSENT,
        UNKNOWN
    }

    /** @param reason short machine-readable cause - goes into finding evidence and module metadata */
    public record Outcome(Status status, String reason) {
        static Outcome valid() {
            return new Outcome(Status.VALID, "valid_policy");
        }

        static Outcome absent(String reason) {
            return new Outcome(Status.ABSENT, reason);
        }

        static Outcome unknown(String reason) {
            return new Outcome(Status.UNKNOWN, reason);
        }
    }

    private MtaStsPolicyCheck() {}

    /**
     * The policy host's address lookups, before any connection is attempted. Null means the host
     * resolves and the HTTPS fetch should go ahead; otherwise the outcome without fetching. Done
     * through the same resolver path as every other posture lookup because the JDK's own resolution
     * inside the HTTP client reports NXDOMAIN and SERVFAIL as the same UnknownHostException.
     */
    static Outcome fromHostLookup(FallbackDnsLookup.Answer a, FallbackDnsLookup.Answer aaaa) {
        if (!a.isEmpty() || (aaaa != null && !aaaa.isEmpty())) {
            return null;
        }
        if (!a.answered() || aaaa == null || !aaaa.answered()) {
            return Outcome.unknown("policy_host_lookup_failed");
        }
        return Outcome.absent("policy_host_not_found");
    }

    static Outcome fromResponse(int statusCode, String bodyPrefix) {
        if (statusCode >= 200 && statusCode < 300) {
            return hasStsV1Version(bodyPrefix) ? Outcome.valid() : Outcome.absent("no_stsv1_version_line");
        }
        if (statusCode >= 300 && statusCode < 400) {
            return Outcome.absent("redirect_not_followed");
        }
        if (statusCode == 429 || statusCode >= 500) {
            return Outcome.unknown("http_" + statusCode);
        }
        return Outcome.absent("http_" + statusCode);
    }

    static Outcome fromException(Throwable e) {
        if (e instanceof SafeHttpGet.TooManyRedirectsException) {
            return Outcome.absent("redirect_not_followed");
        }
        for (Throwable cause = e; cause != null; cause = cause.getCause()) {
            if (cause instanceof CertificateException) {
                return Outcome.absent("tls_certificate_invalid");
            }
        }
        if (e instanceof HttpTimeoutException) {
            return Outcome.unknown("timeout");
        }
        return Outcome.unknown("fetch_failed: " + e.getClass().getSimpleName());
    }

    static boolean hasStsV1Version(String body) {
        return body != null && STS_V1_VERSION.matcher(body).find();
    }
}
