package org.freedonia.bloodhound.worker.modules.typosquat;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.awt.Color;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.util.List;
import java.util.Map;
import javax.imageio.ImageIO;
import org.freedonia.bloodhound.worker.modules.common.FakeDns;
import org.freedonia.bloodhound.worker.modules.subdomain.SubdomainDnsResolver;
import org.freedonia.bloodhound.worker.modules.whois.WhoisFetcher;
import org.junit.jupiter.api.Test;

class TyposquatCheckerTest {

    private static final String ROOT_HOSTNAME = "realsite.com";

    private final FakeDns dns = new FakeDns();
    private final SubdomainDnsResolver dnsResolver = new SubdomainDnsResolver(dns);
    private final WhoisFetcher whoisFetcher = mock(WhoisFetcher.class);
    private final TyposquatScreenshotter screenshotter = mock(TyposquatScreenshotter.class);
    private final TyposquatPageProbe pageProbe = mock(TyposquatPageProbe.class);
    private final TyposquatChecker checker = new TyposquatChecker(dnsResolver, whoisFetcher, screenshotter, pageProbe);

    private static byte[] solidPng(Color color) {
        try {
            BufferedImage image = new BufferedImage(100, 100, BufferedImage.TYPE_INT_RGB);
            var g = image.getGraphics();
            g.setColor(color);
            g.fillRect(0, 0, 100, 100);
            g.dispose();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ImageIO.write(image, "png", out);
            return out.toByteArray();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * Regression test for a real false positive: example.co.uk permuted (via HYPHENATION) into
     * example.c-o.uk, where c-o.uk itself is wildcarded (a squatter catching typos of "co.uk"
     * wholesale) so ANY subdomain of it resolves - not because "example" specifically was
     * registered. The checker must probe c-o.uk's own wildcard status and flag the candidate
     * as an artifact rather than a genuine registration.
     */
    @Test
    void resolvingCandidateUnderAWildcardedParentZone_flaggedAsWildcardArtifact() {
        var candidate = new PermutationGenerator.Candidate("example.c-o.uk", "HYPHENATION");
        dns.a("example.c-o.uk", "203.0.113.5");
        // Any other name under c-o.uk - including the random wildcard probe - also resolves: the
        // zone is wildcarded.
        dns.wildcard("c-o.uk", "203.0.113.99");

        List<TyposquatChecker.CheckedCandidate> result = checker.check(ROOT_HOSTNAME, List.of(candidate)).candidates();

        assertThat(result).hasSize(1);
        assertThat(result.get(0).resolvedIps()).isNotEmpty();
        assertThat(result.get(0).wildcardArtifact()).isTrue();
        assertThat(result.get(0).screenshotPng()).isNull();
        assertThat(result.get(0).visualSimilarityPercent()).isNull();
        // Never worth a WHOIS lookup or a screenshot for a wildcard artifact - it isn't a real signal.
        verifyNoInteractions(whoisFetcher);
        verifyNoInteractions(screenshotter);
    }

    @Test
    void resolvingCandidateWhoseParentZoneIsNotWildcarded_notFlaggedAsArtifact() throws Exception {
        var candidate = new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION");
        dns.a("raelsite.com", "198.51.100.7");
        // The wildcard probe under "com" (raelsite.com's parent) is NXDOMAIN - com isn't wildcarded.
        when(whoisFetcher.fetch("raelsite.com")).thenThrow(new RuntimeException("no whois data"));

        List<TyposquatChecker.CheckedCandidate> result = checker.check(ROOT_HOSTNAME, List.of(candidate)).candidates();

        assertThat(result).hasSize(1);
        assertThat(result.get(0).resolvedIps()).containsExactly("198.51.100.7");
        assertThat(result.get(0).wildcardArtifact()).isFalse();
    }

    @Test
    void genuineCandidate_screenshotsBothRealSiteAndCandidate_computesSimilarity() {
        var candidate = new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION");
        dns.a("raelsite.com", "198.51.100.7");
        when(screenshotter.capture(ROOT_HOSTNAME)).thenReturn(ScreenshotSimilarityTest.pagePng(1));
        when(screenshotter.capture("raelsite.com")).thenReturn(ScreenshotSimilarityTest.pagePng(1));

        TyposquatChecker.CheckResult checkResult = checker.check(ROOT_HOSTNAME, List.of(candidate));

        assertThat(checkResult.candidates()).hasSize(1);
        assertThat(checkResult.candidates().get(0).screenshotPng()).isNotNull();
        assertThat(checkResult.candidates().get(0).visualSimilarityPercent()).isEqualTo(100);
        // The real site's own screenshot is returned too, for a UI side-by-side - not just consumed
        // internally for hashing.
        assertThat(checkResult.realSiteScreenshotPng()).isNotNull();
        verify(screenshotter, times(1)).capture(ROOT_HOSTNAME);
        verify(screenshotter, times(1)).capture("raelsite.com");
    }

    @Test
    void noGenuineCandidates_realSiteNeverScreenshotted_resultCarriesNullRealSiteScreenshot() {
        var candidate = new PermutationGenerator.Candidate("dead.com", "OMISSION");

        TyposquatChecker.CheckResult checkResult = checker.check(ROOT_HOSTNAME, List.of(candidate));

        assertThat(checkResult.realSiteScreenshotPng()).isNull();
        verifyNoInteractions(screenshotter);
    }

    @Test
    void realSiteScreenshotFails_candidateGetsNoSimilarityScore_stillNoWastedScreenshotCall() {
        var candidate = new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION");
        dns.a("raelsite.com", "198.51.100.7");
        when(screenshotter.capture(ROOT_HOSTNAME)).thenReturn(null);

        List<TyposquatChecker.CheckedCandidate> result = checker.check(ROOT_HOSTNAME, List.of(candidate)).candidates();

        assertThat(result.get(0).screenshotPng()).isNull();
        assertThat(result.get(0).visualSimilarityPercent()).isNull();
        // The real site's screenshot failed to hash - never worth also screenshotting the candidate.
        verify(screenshotter, never()).capture("raelsite.com");
    }

    @Test
    void multipleGenuineCandidates_realSiteScreenshottedOnlyOnce() {
        var candidateA = new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION");
        var candidateB = new PermutationGenerator.Candidate("rea1site.com", "HOMOGLYPH");
        dns.a("raelsite.com", "198.51.100.7").a("rea1site.com", "198.51.100.8");
        when(screenshotter.capture(eq(ROOT_HOSTNAME))).thenReturn(solidPng(Color.GREEN));
        when(screenshotter.capture(eq("raelsite.com"))).thenReturn(solidPng(Color.RED));
        when(screenshotter.capture(eq("rea1site.com"))).thenReturn(solidPng(Color.GREEN));

        checker.check(ROOT_HOSTNAME, List.of(candidateA, candidateB));

        verify(screenshotter, times(1)).capture(ROOT_HOSTNAME);
    }

    @Test
    void nonResolvingCandidate_neverProbedForWildcardOrScreenshotted() {
        var candidate = new PermutationGenerator.Candidate("dead.com", "OMISSION");

        List<TyposquatChecker.CheckedCandidate> result = checker.check(ROOT_HOSTNAME, List.of(candidate)).candidates();

        assertThat(result).hasSize(1);
        assertThat(result.get(0).resolvedIps()).isEmpty();
        assertThat(result.get(0).wildcardArtifact()).isFalse();
        assertThat(result.get(0).screenshotPng()).isNull();
        // Only the candidate's own lookups - no wildcard probe batch was ever needed.
        assertThat(dns.queries()).noneMatch(q -> q.startsWith("bh-wildcard-probe-"));
        verifyNoInteractions(screenshotter);
    }

    @Test
    void emptyInput_returnsEmpty_neverCallsResolverOrScreenshotter() {
        List<TyposquatChecker.CheckedCandidate> result = checker.check(ROOT_HOSTNAME, List.of()).candidates();
        assertThat(result).isEmpty();
        assertThat(dns.queries()).isEmpty();
        verifyNoInteractions(screenshotter);
    }

    @Test
    void genuineCandidateWithMxRecords_mxConfiguredTrue() {
        var candidate = new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION");
        dns.a("raelsite.com", "198.51.100.7");
        dns.mx("raelsite.com", "mail.raelsite.com");

        List<TyposquatChecker.CheckedCandidate> result = checker.check(ROOT_HOSTNAME, List.of(candidate)).candidates();

        assertThat(result.get(0).mxConfigured()).isTrue();
    }

    @Test
    void genuineCandidateMailingIntoTheBrandsOwnMailServers_brandControlled() {
        var candidate = new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION");
        dns.a("raelsite.com", "198.51.100.7");
        dns.mx("raelsite.com", "mx1." + ROOT_HOSTNAME).mx(ROOT_HOSTNAME, "mx1." + ROOT_HOSTNAME);

        List<TyposquatChecker.CheckedCandidate> result = checker.check(ROOT_HOSTNAME, List.of(candidate)).candidates();

        assertThat(result.get(0).disposition()).isEqualTo(TyposquatDecisionLogic.Disposition.BRAND_CONTROLLED);
    }

    @Test
    void candidateOnTheSameGoogleWorkspaceMxAsTheBrand_notBrandControlled() {
        stubGenuine("raelsite.com");
        dns.mx("raelsite.com", "aspmx.l.google.com").mx(ROOT_HOSTNAME, "aspmx.l.google.com");

        var result = checker.check(ROOT_HOSTNAME, List.of(new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION")));

        assertThat(result.candidates().get(0).disposition()).isEqualTo(TyposquatDecisionLogic.Disposition.UNKNOWN);
    }

    @Test
    void blankCandidateScreenshot_droppedAndNotScored() {
        stubGenuine("raelsite.com");
        when(screenshotter.capture(ROOT_HOSTNAME)).thenReturn(ScreenshotSimilarityTest.pagePng(1));
        when(screenshotter.capture("raelsite.com")).thenReturn(solidPng(Color.WHITE));

        var candidate = checker.check(ROOT_HOSTNAME, List.of(new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION")))
                .candidates().get(0);

        assertThat(candidate.screenshotPng()).isNull();
        assertThat(candidate.visualSimilarityPercent()).isNull();
    }

    @Test
    void brandServesABotChallenge_noSimilarityScores_screenshotsKept() {
        stubGenuine("raelsite.com");
        when(screenshotter.capture(ROOT_HOSTNAME)).thenReturn(ScreenshotSimilarityTest.pagePng(1));
        when(screenshotter.capture("raelsite.com")).thenReturn(ScreenshotSimilarityTest.pagePng(1));
        when(pageProbe.probe(ROOT_HOSTNAME)).thenReturn(new TyposquatPageProbe.PageInfo(ROOT_HOSTNAME, false, true));

        var candidate = checker.check(ROOT_HOSTNAME, List.of(new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION")))
                .candidates().get(0);

        assertThat(candidate.visualSimilarityPercent()).isNull();
        assertThat(candidate.screenshotPng()).isNotNull();
    }

    @Test
    void parkedCandidate_classifiedParked_notScored() {
        stubGenuine("raelsite.com");
        when(screenshotter.capture(ROOT_HOSTNAME)).thenReturn(ScreenshotSimilarityTest.pagePng(1));
        when(screenshotter.capture("raelsite.com")).thenReturn(ScreenshotSimilarityTest.pagePng(1));
        when(pageProbe.probe("raelsite.com")).thenReturn(new TyposquatPageProbe.PageInfo("raelsite.com", true, false));

        var candidate = checker.check(ROOT_HOSTNAME, List.of(new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION")))
                .candidates().get(0);

        assertThat(candidate.disposition()).isEqualTo(TyposquatDecisionLogic.Disposition.PARKED);
        assertThat(candidate.visualSimilarityPercent()).isNull();
    }

    @Test
    void candidateRedirectingToTheBrand_classifiedAsSuch() {
        stubGenuine("raelsite.com");
        when(pageProbe.probe("raelsite.com")).thenReturn(new TyposquatPageProbe.PageInfo("www." + ROOT_HOSTNAME, false, false));

        var candidate = checker.check(ROOT_HOSTNAME, List.of(new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION")))
                .candidates().get(0);

        assertThat(candidate.disposition()).isEqualTo(TyposquatDecisionLogic.Disposition.REDIRECTS_TO_BRAND);
    }

    @Test
    void localhostMx_notMailRouting() {
        stubGenuine("raelsite.com");
        dns.mx("raelsite.com", "localhost");

        var candidate = checker.check(ROOT_HOSTNAME, List.of(new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION")))
                .candidates().get(0);

        assertThat(candidate.mxConfigured()).isFalse();
    }

    private void stubGenuine(String domain) {
        dns.a(domain, "198.51.100.7");
    }

    @Test
    void genuineCandidateWithNoMxRecords_mxConfiguredFalse() {
        var candidate = new PermutationGenerator.Candidate("raelsite.com", "TRANSPOSITION");
        dns.a("raelsite.com", "198.51.100.7");

        List<TyposquatChecker.CheckedCandidate> result = checker.check(ROOT_HOSTNAME, List.of(candidate)).candidates();

        assertThat(result.get(0).mxConfigured()).isFalse();
    }

    @Test
    void wildcardArtifact_neverProbedForMx() {
        var candidate = new PermutationGenerator.Candidate("example.c-o.uk", "HYPHENATION");
        dns.a("example.c-o.uk", "203.0.113.5");
        dns.wildcard("c-o.uk", "203.0.113.99");

        List<TyposquatChecker.CheckedCandidate> result = checker.check(ROOT_HOSTNAME, List.of(candidate)).candidates();

        assertThat(result.get(0).mxConfigured()).isFalse();
        verifyNoInteractions(whoisFetcher);
        assertThat(dns.queries()).noneMatch(q -> q.endsWith(" MX"));
    }


    // ---- unknown is not unregistered: a lookup that got no answer settles nothing ---------------

    private TyposquatChecker.CheckedCandidate checkOne(String domain) {
        return checker.check(ROOT_HOSTNAME, List.of(new PermutationGenerator.Candidate(domain, "TRANSPOSITION")))
                .candidates().get(0);
    }

    @Test
    void candidateLookupFailed_registrationUnknown_noFinding_noFollowUpWork() {
        dns.fail("raelsite.com");

        var candidate = checkOne("raelsite.com");

        assertThat(candidate.evaluation()).isEqualTo(TyposquatChecker.Evaluation.REGISTRATION_UNKNOWN);
        assertThat(TyposquatDecisionLogic.decide(List.of(candidate))).isEmpty();
        verifyNoInteractions(whoisFetcher);
        verifyNoInteractions(screenshotter);
    }

    @Test
    void definitivelyUnregisteredCandidate_isEvaluated_soItsOpenFindingResolves() {
        var candidate = checkOne("dead.com");

        assertThat(candidate.evaluation()).isEqualTo(TyposquatChecker.Evaluation.EVALUATED);
        assertThat(candidate.resolvedIps()).isEmpty();
    }

    /**
     * A resolving candidate whose parent's wildcard probe failed may be a wildcard artefact:
     * reporting it as a registered lookalike would be the very false positive the probe exists to
     * stop, so it is unknown - not registered, not unregistered.
     */
    @Test
    void wildcardProbeFailed_resolvingCandidateIsNotReportedAsRegistered() {
        dns.a("example.c-o.uk", "203.0.113.5").failUnder("c-o.uk");

        var candidate = checker.check(ROOT_HOSTNAME, List.of(new PermutationGenerator.Candidate("example.c-o.uk", "HYPHENATION")))
                .candidates().get(0);

        assertThat(candidate.evaluation()).isEqualTo(TyposquatChecker.Evaluation.REGISTRATION_UNKNOWN);
        assertThat(candidate.wildcardArtifact()).isFalse();
        assertThat(TyposquatDecisionLogic.decide(List.of(candidate))).isEmpty();
        verifyNoInteractions(whoisFetcher);
    }

    @Test
    void candidateMxLookupFailed_classificationUnknown_noFinding() {
        dns.a("raelsite.com", "198.51.100.7").fail("raelsite.com", org.xbill.DNS.Type.MX);

        var candidate = checkOne("raelsite.com");

        assertThat(candidate.evaluation()).isEqualTo(TyposquatChecker.Evaluation.CLASSIFICATION_UNKNOWN);
        assertThat(TyposquatDecisionLogic.decide(List.of(candidate))).isEmpty();
    }

    /** Without the brand's own NS a defensive registration can't be told from a squatter's. */
    @Test
    void brandNsLookupFailed_everyGenuineCandidateIsClassificationUnknown() {
        dns.a("raelsite.com", "198.51.100.7").fail(ROOT_HOSTNAME, org.xbill.DNS.Type.NS);

        assertThat(checkOne("raelsite.com").evaluation()).isEqualTo(TyposquatChecker.Evaluation.CLASSIFICATION_UNKNOWN);
    }

    @Test
    void genuineCandidateWithAllLookupsAnswered_isEvaluatedAndReported() {
        dns.a("raelsite.com", "198.51.100.7");

        var candidate = checkOne("raelsite.com");

        assertThat(candidate.evaluation()).isEqualTo(TyposquatChecker.Evaluation.EVALUATED);
        assertThat(TyposquatDecisionLogic.decide(List.of(candidate)))
                .extracting(org.freedonia.bloodhound.common.findings.RawFinding::ruleId)
                .contains("TYPOSQUAT_DOMAIN_REGISTERED");
    }
}
