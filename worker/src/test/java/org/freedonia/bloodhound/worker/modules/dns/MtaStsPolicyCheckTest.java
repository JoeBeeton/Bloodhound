package org.freedonia.bloodhound.worker.modules.dns;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.ConnectException;
import java.net.http.HttpTimeoutException;
import java.security.cert.CertificateException;
import java.util.List;
import javax.net.ssl.SSLHandshakeException;
import org.freedonia.bloodhound.common.net.SafeHttpGet;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup.Answer;
import org.junit.jupiter.api.Test;

/**
 * Each class of MTA-STS policy-fetch result: ABSENT where a compliant sender would also end up with
 * no policy (so EMAIL_MTA_STS_MISSING is true), UNKNOWN where the failure says more about the path
 * from this worker than about the domain. Every failure used to be "missing", and every 2xx
 * "present".
 */
class MtaStsPolicyCheckTest {

    private static final String POLICY = "version: STSv1\r\nmode: enforce\r\nmx: mx.example.com\r\nmax_age: 86400\r\n";

    private static MtaStsPolicyCheck.Status statusOf(MtaStsPolicyCheck.Outcome outcome) {
        return outcome.status();
    }

    @Test
    void validPolicy_isValid() {
        assertThat(statusOf(MtaStsPolicyCheck.fromResponse(200, POLICY))).isEqualTo(MtaStsPolicyCheck.Status.VALID);
        assertThat(MtaStsPolicyCheck.hasStsV1Version("mode: testing\nversion:STSv1\n")).isTrue();
    }

    /** A parked page or catch-all route answering 200 to any path is not a policy. */
    @Test
    void okWithoutVersionLine_isAbsent() {
        MtaStsPolicyCheck.Outcome outcome = MtaStsPolicyCheck.fromResponse(200, "<html>Welcome to example.com</html>");

        assertThat(outcome.status()).isEqualTo(MtaStsPolicyCheck.Status.ABSENT);
        assertThat(outcome.reason()).isEqualTo("no_stsv1_version_line");
        assertThat(MtaStsPolicyCheck.hasStsV1Version("version: STSv2")).isFalse();
        assertThat(MtaStsPolicyCheck.hasStsV1Version(null)).isFalse();
    }

    @Test
    void notFoundAndOtherRefusals_areAbsent() {
        assertThat(MtaStsPolicyCheck.fromResponse(404, null))
                .isEqualTo(new MtaStsPolicyCheck.Outcome(MtaStsPolicyCheck.Status.ABSENT, "http_404"));
        assertThat(statusOf(MtaStsPolicyCheck.fromResponse(410, null))).isEqualTo(MtaStsPolicyCheck.Status.ABSENT);
        assertThat(statusOf(MtaStsPolicyCheck.fromResponse(403, null))).isEqualTo(MtaStsPolicyCheck.Status.ABSENT);
    }

    /** RFC 8461 3.3: redirects are not followed, so a policy behind one is no policy - whether as a status or as SafeHttpGet's exception. */
    @Test
    void redirect_isAbsent() {
        assertThat(statusOf(MtaStsPolicyCheck.fromResponse(301, null))).isEqualTo(MtaStsPolicyCheck.Status.ABSENT);
        assertThat(MtaStsPolicyCheck.fromException(new SafeHttpGet.TooManyRedirectsException("exceeded 0 redirects")))
                .isEqualTo(new MtaStsPolicyCheck.Outcome(MtaStsPolicyCheck.Status.ABSENT, "redirect_not_followed"));
    }

    @Test
    void serverErrorsAndRateLimits_areUnknown() {
        assertThat(statusOf(MtaStsPolicyCheck.fromResponse(500, null))).isEqualTo(MtaStsPolicyCheck.Status.UNKNOWN);
        assertThat(statusOf(MtaStsPolicyCheck.fromResponse(503, null))).isEqualTo(MtaStsPolicyCheck.Status.UNKNOWN);
        assertThat(statusOf(MtaStsPolicyCheck.fromResponse(429, null))).isEqualTo(MtaStsPolicyCheck.Status.UNKNOWN);
    }

    @Test
    void timeoutsAndConnectionFailures_areUnknown() {
        assertThat(MtaStsPolicyCheck.fromException(new HttpTimeoutException("deadline")))
                .isEqualTo(new MtaStsPolicyCheck.Outcome(MtaStsPolicyCheck.Status.UNKNOWN, "timeout"));
        assertThat(statusOf(MtaStsPolicyCheck.fromException(new ConnectException("refused"))))
                .isEqualTo(MtaStsPolicyCheck.Status.UNKNOWN);
        assertThat(statusOf(MtaStsPolicyCheck.fromException(new SSLHandshakeException("Remote host terminated the handshake"))))
                .isEqualTo(MtaStsPolicyCheck.Status.UNKNOWN);
        assertThat(statusOf(MtaStsPolicyCheck.fromException(new InterruptedException())))
                .isEqualTo(MtaStsPolicyCheck.Status.UNKNOWN);
    }

    /** RFC 8461 3.3 requires a valid certificate; every compliant sender fails the same way, so this is a real finding. */
    @Test
    void certificateValidationFailure_isAbsent() {
        SSLHandshakeException handshake = new SSLHandshakeException("PKIX path validation failed");
        handshake.initCause(new CertificateException("No subject alternative DNS name matching mta-sts.example.com found."));

        assertThat(MtaStsPolicyCheck.fromException(handshake))
                .isEqualTo(new MtaStsPolicyCheck.Outcome(MtaStsPolicyCheck.Status.ABSENT, "tls_certificate_invalid"));
    }

    @Test
    void policyHostLookups() throws Exception {
        Answer nx = Answer.nxdomain("public");
        Answer resolves = Answer.records(
                List.of(new org.xbill.DNS.ARecord(
                        org.xbill.DNS.Name.fromString("mta-sts.example.com."), org.xbill.DNS.DClass.IN, 300,
                        java.net.InetAddress.getByName("192.0.2.25"))),
                "public");

        assertThat(MtaStsPolicyCheck.fromHostLookup(resolves, null)).isNull();
        assertThat(MtaStsPolicyCheck.fromHostLookup(nx, nx))
                .isEqualTo(new MtaStsPolicyCheck.Outcome(MtaStsPolicyCheck.Status.ABSENT, "policy_host_not_found"));
        assertThat(statusOf(MtaStsPolicyCheck.fromHostLookup(Answer.FAILED, nx))).isEqualTo(MtaStsPolicyCheck.Status.UNKNOWN);
        assertThat(statusOf(MtaStsPolicyCheck.fromHostLookup(nx, Answer.FAILED))).isEqualTo(MtaStsPolicyCheck.Status.UNKNOWN);
    }
}
