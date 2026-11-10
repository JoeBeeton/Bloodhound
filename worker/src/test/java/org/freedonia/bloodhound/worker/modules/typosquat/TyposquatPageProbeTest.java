package org.freedonia.bloodhound.worker.modules.typosquat;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class TyposquatPageProbeTest {

    @Test
    void forSaleLander_parking() {
        var page = TyposquatPageProbe.classify(
                "exampl.com", "<html><title>exampl.com</title><h1>This domain may be for sale!</h1></html>");
        assertThat(page.parkingPage()).isTrue();
        assertThat(page.challengePage()).isFalse();
        assertThat(page.landingHost()).isEqualTo("exampl.com");
    }

    @Test
    void redirectedToAMarketplace_parking() {
        var page = TyposquatPageProbe.classify("domains.atom.com", "<html><body>Premium name</body></html>");
        assertThat(page.parkingPage()).isTrue();
    }

    @Test
    void ordinaryBusinessSite_notParkingOrChallenge() {
        var page = TyposquatPageProbe.classify(
                "exampl.com", "<html><title>Exampl Furniture</title><p>Handmade tables since 1998</p></html>");
        assertThat(page.parkingPage()).isFalse();
        assertThat(page.challengePage()).isFalse();
    }

    @Test
    void botChallenge_detected() {
        var page = TyposquatPageProbe.classify(
                "www.example.com", "<html><title>Just a quick security check | Example</title></html>");
        assertThat(page.challengePage()).isTrue();
    }

    @Test
    void metaRefreshStub_landingHostIsTheRefreshTarget() {
        var page = TyposquatPageProbe.classify(
                "exampl.com",
                "<html><head><meta http-equiv=\"refresh\" content=\"0;url=https://www.example.com/\"></head></html>");
        assertThat(page.landingHost()).isEqualTo("www.example.com");
    }

    /**
     * A phishing page commonly forwards victims to the real brand after capturing credentials -
     * that script must not make the page count as "redirects to the brand".
     */
    @Test
    void jsRedirectInsideAFullPage_ignored() {
        String body = "<html><form action=\"/collect\"><input name=\"password\"></form>"
                + "<script>function done(){ window.location.href = \"https://www.example.com/login\"; }</script>"
                + "x".repeat(5_000) + "</html>";
        assertThat(TyposquatPageProbe.classify("exampl.com", body).landingHost()).isEqualTo("exampl.com");
    }

    @Test
    void jsRedirectStub_followed() {
        var page = TyposquatPageProbe.classify(
                "exampl.com", "<script>window.location.href = \"https://www.example.com/\";</script>");
        assertThat(page.landingHost()).isEqualTo("www.example.com");
    }

    @Test
    void clientSideRedirectPatterns_areSuperLinear_butOnlyEverSeeAFourKilobyteStub() {
        // META_REFRESH has three unbounded [^>]/[^"'] stretches in a row and is polynomial on a
        // crafted page - measured while checking every worker regex for the shape a security
        // review flagged elsewhere. It was left as written because classify() only applies it
        // to bodies of at most 4,096 characters (MAX_REDIRECT_STUB_BYTES): the worst case found
        // at that size is ~150 ms. This pins both halves - fast at the cap, and not applied at
        // all above it - so raising the cap, or dropping the length check, shows up here.
        String unit = "<meta http-equiv=refresh ";
        String atCap = (unit.repeat(2_700 / unit.length()) + "content=\"".repeat(200)).substring(0, 4_096);
        String overCap = unit.repeat(300_000 / unit.length()) + "content=\"".repeat(1_000);
        TyposquatPageProbe.classify("a.example", "<html>warm-up</html>");

        long start = System.nanoTime();
        TyposquatPageProbe.classify("a.example", atCap);
        long atCapMs = (System.nanoTime() - start) / 1_000_000;
        start = System.nanoTime();
        TyposquatPageProbe.classify("a.example", overCap);
        long overCapMs = (System.nanoTime() - start) / 1_000_000;

        org.assertj.core.api.Assertions.assertThat(atCapMs).isLessThan(2_000);
        org.assertj.core.api.Assertions.assertThat(overCapMs).isLessThan(500);
    }
}
