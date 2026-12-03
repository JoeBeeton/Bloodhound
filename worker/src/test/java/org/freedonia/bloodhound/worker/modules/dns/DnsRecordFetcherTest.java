package org.freedonia.bloodhound.worker.modules.dns;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.worker.modules.common.DnsLookup;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup.Answer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CAARecord;
import org.xbill.DNS.DNSKEYRecord;
import org.xbill.DNS.SOARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.MXRecord;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.TextParseException;
import org.xbill.DNS.Type;

/**
 * DnsRecordFetcher against a fake resolver: which lookups count as definitively absent, which as
 * unknown, and the two MX/SPF shapes that used to be reported as dangling. No network - every
 * name/type not given an answer below is NXDOMAIN from the "public" resolver.
 */
class DnsRecordFetcherTest {

    private static final String PUBLIC = FallbackDnsLookup.RESOLVER_PUBLIC;

    private final Map<String, Answer> answers = new HashMap<>();
    private Predicate<String> failing = key -> false;
    private final List<String> asked = new ArrayList<>();
    private final List<String> policyFetches = new ArrayList<>();
    private MtaStsPolicyCheck.Outcome policyOutcome = new MtaStsPolicyCheck.Outcome(MtaStsPolicyCheck.Status.VALID, "valid_policy");

    private final DnsLookup fake = (name, type) -> {
        String key = name + " " + Type.string(type);
        asked.add(key);
        if (failing.test(key)) {
            return Answer.FAILED;
        }
        return answers.getOrDefault(key, Answer.nxdomain(PUBLIC));
    };

    private final DnsRecordFetcher fetcher = new DnsRecordFetcher(fake, url -> {
        policyFetches.add(url);
        return policyOutcome;
    });

    private static Name name(String n) throws TextParseException {
        return Name.fromString(n.endsWith(".") ? n : n + ".");
    }

    private void txt(String owner, String value) throws TextParseException {
        answers.put(owner + " TXT", Answer.records(List.of(new TXTRecord(name(owner), DClass.IN, 300, value)), PUBLIC));
    }

    private void mx(String owner, String... targets) throws TextParseException {
        List<Record> records = new ArrayList<>();
        for (String target : targets) {
            records.add(new MXRecord(name(owner), DClass.IN, 300, ".".equals(target) ? 0 : 10,
                    ".".equals(target) ? Name.root : name(target)));
        }
        answers.put(owner + " MX", Answer.records(records, PUBLIC));
    }

    private void a(String owner) throws Exception {
        answers.put(owner + " A", Answer.records(
                List.of(new ARecord(name(owner), DClass.IN, 300, InetAddress.getByName("192.0.2.10"))), PUBLIC));
    }

    @BeforeEach
    void healthyZone() throws Exception {
        answers.put("example.com NS", Answer.records(
                List.of(new NSRecord(name("example.com"), DClass.IN, 300, name("ns1.example.net"))), PUBLIC));
        txt("example.com", "v=spf1 -all");
        txt("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:d@example.com");
    }

    @Test
    void canaryUnanswered_failsTheJob() {
        failing = key -> key.equals("example.com NS");

        assertThatThrownBy(() -> fetcher.fetch("example.com")).isInstanceOf(ScanModuleException.class);
    }

    /** The defect itself: one SERVFAIL after a healthy canary used to be a HIGH "DMARC missing". */
    @Test
    void dmarcLookupUnanswered_isUnknownNotAbsent() throws Exception {
        failing = key -> key.equals("_dmarc.example.com TXT");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.coverage().isUnknown(DnsCheck.DMARC)).isTrue();
        assertThat(records.coverage().unknownLookups()).contains("_dmarc.example.com TXT");
        assertThat(DnsPostureParser.parse("example.com", records)).extracting(f -> f.ruleId())
                .doesNotContain("DNS_DMARC_MISSING");
    }

    @Test
    void dmarcNxdomain_isAbsent_andTheFindingSaysSo() throws Exception {
        answers.remove("_dmarc.example.com TXT");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.coverage().isUnknown(DnsCheck.DMARC)).isFalse();
        assertThat(DnsPostureParser.parse("example.com", records))
                .filteredOn(f -> f.ruleId().equals("DNS_DMARC_MISSING"))
                .singleElement()
                .satisfies(f -> assertThat(f.evidence())
                        .containsEntry("queriedName", "_dmarc.example.com")
                        .containsEntry("rcode", "NXDOMAIN")
                        .containsEntry("resolver", PUBLIC));
    }

    /** RFC 7505: "MX 0 ." says the domain takes no mail - not an MX pointing at a dangling host called ".". */
    @Test
    void nullMx_isNotDangling_andIsExposed() throws Exception {
        mx("example.com", ".");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.nullMx()).isTrue();
        assertThat(records.danglingMxHosts()).isEmpty();
        assertThat(records.coverage().isUnknown(DnsCheck.MX_TARGETS)).isFalse();
        assertThat(asked).noneMatch(key -> key.startsWith(". ") || key.startsWith(" "));
    }

    @Test
    void ordinaryMx_isNotNullMx() throws Exception {
        mx("example.com", "mx.example.net");
        a("mx.example.net");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.nullMx()).isFalse();
        assertThat(records.danglingMxHosts()).isEmpty();
    }

    @Test
    void mxTargetWithNoAddress_definitively_isDangling() throws Exception {
        mx("example.com", "gone.example.net");

        assertThat(fetcher.fetch("example.com").danglingMxHosts()).containsExactly("gone.example.net");
    }

    /** A failed A lookup is not "does not resolve" - that read was a HIGH finding from a network blip. */
    @Test
    void mxTargetLookupFailed_isUnknownNotDangling() throws Exception {
        mx("example.com", "flaky.example.net", "gone.example.net");
        failing = key -> key.equals("flaky.example.net A");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.danglingMxHosts()).containsExactly("gone.example.net");
        assertThat(records.coverage().isUnknown(DnsCheck.MX_TARGETS)).isTrue();
        assertThat(records.coverage().unknownLookups()).contains("flaky.example.net A");
    }

    @Test
    void mxLookupItselfFailed_isUnknown() throws Exception {
        failing = key -> key.equals("example.com MX");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.coverage().isUnknown(DnsCheck.MX)).isTrue();
        assertThat(DnsPostureParser.evaluate("example.com", records).unevaluatedRules())
                .contains("DNS_MX_TO_DANGLING_HOST");
    }

    @Test
    void spfMacroInclude_isNotLookedUpLiterally_norReportedDangling() throws Exception {
        txt("example.com", "v=spf1 include:%{ir}.%{v}.%{d}.spf.example.net -all");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.danglingSpfIncludes()).isEmpty();
        assertThat(records.spfLookupCount()).isEqualTo(1);
        assertThat(asked).noneMatch(key -> key.contains("%{"));
    }

    @Test
    void spfIncludeLookupFailed_isUnknownNotDangling() throws Exception {
        txt("example.com", "v=spf1 include:_spf.example.net -all");
        failing = key -> key.equals("_spf.example.net TXT");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.danglingSpfIncludes()).isEmpty();
        assertThat(records.coverage().isUnknown(DnsCheck.SPF_INCLUDES)).isTrue();
        assertThat(records.coverage().isUnknown(DnsCheck.SPF_WALK)).isTrue();
        assertThat(records.spfLookupCountIsLowerBound()).isTrue();
    }

    @Test
    void dkimSelectorLookupFailed_isUnknown() throws Exception {
        failing = key -> key.equals("google._domainkey.example.com TXT");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.coverage().isUnknown(DnsCheck.DKIM)).isTrue();
        assertThat(DnsPostureParser.parse("example.com", records)).extracting(f -> f.ruleId())
                .doesNotContain("DNS_DKIM_NOT_DETECTED");
    }

    @Test
    void wildcardProbeFailed_isUnknown() throws Exception {
        failing = key -> key.startsWith("bh-wildcard-probe-");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.wildcardDnsDetected()).isFalse();
        assertThat(records.coverage().isUnknown(DnsCheck.WILDCARD)).isTrue();
    }

    /** No policy host at all is a definitive absence - and needs no HTTPS request to establish. */
    @Test
    void mtaStsPolicyHostNxdomain_isAbsentWithoutFetching() throws Exception {
        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.mtaStsPolicy()).isEqualTo(new MtaStsPolicyCheck.Outcome(MtaStsPolicyCheck.Status.ABSENT, "policy_host_not_found"));
        assertThat(policyFetches).isEmpty();
    }

    @Test
    void mtaStsPolicyHostLookupFailed_isUnknownWithoutFetching() throws Exception {
        failing = key -> key.startsWith("mta-sts.example.com ");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.mtaStsPolicy().status()).isEqualTo(MtaStsPolicyCheck.Status.UNKNOWN);
        assertThat(records.coverage().isUnknown(DnsCheck.MTA_STS_POLICY)).isTrue();
        assertThat(policyFetches).isEmpty();
    }

    @Test
    void mtaStsPolicyFetchTimedOut_isUnknown_andListedWithItsReason() throws Exception {
        a("mta-sts.example.com");
        txt("_mta-sts.example.com", "v=STSv1; id=1");
        policyOutcome = new MtaStsPolicyCheck.Outcome(MtaStsPolicyCheck.Status.UNKNOWN, "timeout");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(policyFetches).containsExactly("https://mta-sts.example.com/.well-known/mta-sts.txt");
        assertThat(records.mtaStsPolicyFilePresent()).isFalse();
        assertThat(records.coverage().isUnknown(DnsCheck.MTA_STS_POLICY)).isTrue();
        assertThat(records.coverage().unknownLookups())
                .contains("https://mta-sts.example.com/.well-known/mta-sts.txt (timeout)");
        assertThat(DnsPostureParser.evaluate("example.com", records).unevaluatedRules())
                .contains("EMAIL_MTA_STS_MISSING");
    }

    @Test
    void mtaStsValidPolicy_isPresent() throws Exception {
        a("mta-sts.example.com");
        txt("_mta-sts.example.com", "v=STSv1; id=1");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.mtaStsPolicyFilePresent()).isTrue();
        assertThat(DnsPostureParser.parse("example.com", records)).extracting(f -> f.ruleId())
                .doesNotContain("EMAIL_MTA_STS_MISSING");
    }

    // ---- Sub-domain and multi-label-suffix targets (registrable-domain awareness) ----

    private void soa(String owner) throws TextParseException {
        answers.put(owner + " SOA", Answer.records(List.of(new SOARecord(
                name(owner), DClass.IN, 300, name("ns1.example.net"), name("hostmaster." + owner),
                2026010101L, 7200, 900, 1209600, 300)), PUBLIC));
    }

    private void caa(String owner) throws TextParseException {
        answers.put(owner + " CAA", Answer.records(
                List.of(new CAARecord(name(owner), DClass.IN, 300, 0, "issue", "ca.example.net")), PUBLIC));
    }

    private void dnskey(String owner) throws TextParseException {
        answers.put(owner + " DNSKEY", Answer.records(List.of(new DNSKEYRecord(
                name(owner), DClass.IN, 300, 257, 3, 13, new byte[] {1, 2, 3, 4})), PUBLIC));
    }

    private List<String> ruleIds(String host, DnsRecords records) {
        return DnsPostureParser.parse(host, records).stream().map(RawFinding::ruleId).toList();
    }

    @Test
    void apexTarget_asksExactlyTheNamesItAlwaysDid() throws Exception {
        soa("example.com");
        caa("example.com");
        dnskey("example.com");

        DnsRecords records = fetcher.fetch("example.com");

        assertThat(records.dmarcOrgDomain()).isNull();
        assertThat(records.caaFoundAt()).isEqualTo("example.com");
        assertThat(records.zoneApex()).isEqualTo("example.com");
        assertThat(asked).filteredOn(k -> k.endsWith(" CAA") || k.endsWith(" SOA") || k.endsWith(" DNSKEY")
                        || k.startsWith("_dmarc."))
                .containsExactlyInAnyOrder("_dmarc.example.com TXT", "example.com CAA", "example.com SOA",
                        "example.com DNSKEY");
        assertThat(ruleIds("example.com", records))
                .doesNotContain("DNS_DMARC_MISSING", "DNS_CAA_MISSING", "DNSSEC_NOT_ENABLED");
    }

    /** The defect: a sub-domain of a signed zone with org-level DMARC and CAA got three findings. */
    @Test
    void subdomainTarget_inheritsDmarcCaaAndDnssecFromItsOrganization() throws Exception {
        soa("example.com");
        caa("example.com");
        dnskey("example.com");
        answers.put("app.example.com SOA", Answer.nodata(PUBLIC));
        answers.put("app.example.com CAA", Answer.nodata(PUBLIC));

        DnsRecords records = fetcher.fetch("app.example.com");

        assertThat(records.dmarcOrgDomain()).isEqualTo("example.com");
        assertThat(records.caaFoundAt()).isEqualTo("example.com");
        assertThat(records.caaNamesChecked()).containsExactly("app.example.com", "example.com");
        assertThat(records.zoneApex()).isEqualTo("example.com");
        assertThat(asked).doesNotContain("app.example.com DNSKEY", "com CAA", "com SOA");
        assertThat(ruleIds("app.example.com", records))
                .doesNotContain("DNS_DMARC_MISSING", "DNS_CAA_MISSING", "DNSSEC_NOT_ENABLED");
    }

    @Test
    void subdomainTarget_withNothingAnywhere_stillGetsTheMissingFindings_keyedOnTheTarget() throws Exception {
        answers.remove("_dmarc.example.com TXT");
        soa("example.com");

        DnsRecords records = fetcher.fetch("app.example.com");
        List<RawFinding> findings = DnsPostureParser.parse("app.example.com", records);

        assertThat(findings).filteredOn(f -> f.ruleId().equals("DNS_DMARC_MISSING")).singleElement()
                .satisfies(f -> {
                    assertThat(f.affectedAsset()).isEqualTo("_dmarc.app.example.com");
                    assertThat(f.evidence()).containsEntry("organizationalDomain", "example.com");
                });
        assertThat(findings).filteredOn(f -> f.ruleId().equals("DNS_CAA_MISSING")).singleElement()
                .satisfies(f -> {
                    assertThat(f.affectedAsset()).isEqualTo("app.example.com");
                    assertThat(f.evidence()).containsEntry("namesChecked", List.of("app.example.com", "example.com"));
                });
        assertThat(findings).filteredOn(f -> f.ruleId().equals("DNSSEC_NOT_ENABLED")).singleElement()
                .satisfies(f -> {
                    assertThat(f.affectedAsset()).isEqualTo("app.example.com");
                    assertThat(f.evidence()).containsEntry("queriedName", "example.com")
                            .containsEntry("zone", "example.com");
                });
    }

    @Test
    void subdomainTarget_parentLookupsFailed_rulesAreUnevaluatedNotFired() throws Exception {
        answers.remove("_dmarc.example.com TXT");
        soa("example.com");
        failing = key -> key.equals("_dmarc.example.com TXT") || key.equals("example.com CAA")
                || key.equals("example.com DNSKEY");

        DnsRecords records = fetcher.fetch("app.example.com");
        DnsPostureParser.Evaluation evaluation = DnsPostureParser.evaluate("app.example.com", records);

        assertThat(evaluation.findings()).extracting(RawFinding::ruleId)
                .doesNotContain("DNS_DMARC_MISSING", "DNS_CAA_MISSING", "DNSSEC_NOT_ENABLED");
        assertThat(evaluation.unevaluatedRules())
                .contains("DNS_DMARC_MISSING", "DNS_DMARC_POLICY_NONE", "DNS_CAA_MISSING", "DNSSEC_NOT_ENABLED");
        assertThat(records.coverage().unknownLookups())
                .contains("_dmarc.example.com TXT", "example.com CAA", "example.com DNSKEY");
    }

    /** A nearer failure does not matter once an ancestor is known to carry CAA: issuance is restricted either way. */
    @Test
    void caaFoundAboveAFailedLookup_isPresent() throws Exception {
        caa("example.com");
        failing = key -> key.equals("app.example.com CAA");

        DnsRecords records = fetcher.fetch("app.example.com");

        assertThat(records.caaPresent()).isTrue();
        assertThat(records.coverage().isUnknown(DnsCheck.CAA)).isFalse();
    }

    @Test
    void multiLabelSuffix_climbStopsAtTheRegistrableDomain_neverTheRegistrySuffix() throws Exception {
        answers.put("example.co.uk NS", answers.get("example.com NS"));
        soa("example.co.uk");
        txt("_dmarc.example.co.uk", "v=DMARC1; p=reject; rua=mailto:d@example.co.uk");

        DnsRecords records = fetcher.fetch("www.example.co.uk");

        assertThat(records.dmarcOrgDomain()).isEqualTo("example.co.uk");
        assertThat(records.caaNamesChecked()).containsExactly("www.example.co.uk", "example.co.uk");
        assertThat(records.zoneApex()).isEqualTo("example.co.uk");
        assertThat(asked).noneMatch(k -> k.startsWith("co.uk ") || k.startsWith("uk ") || k.startsWith("_dmarc.co.uk"));
        assertThat(ruleIds("www.example.co.uk", records)).doesNotContain("DNS_DMARC_MISSING")
                .contains("DNS_CAA_MISSING");
    }

    @Test
    void delegatedSubzone_isItsOwnZoneApex() throws Exception {
        soa("example.com");
        dnskey("example.com");
        soa("eu.example.com");

        DnsRecords records = fetcher.fetch("app.eu.example.com");

        assertThat(records.zoneApex()).isEqualTo("eu.example.com");
        assertThat(asked).contains("eu.example.com DNSKEY").doesNotContain("example.com SOA");
        // The parent is signed but this sub-zone is not: the finding is real.
        assertThat(ruleIds("app.eu.example.com", records)).contains("DNSSEC_NOT_ENABLED");
    }

    /** A SERVFAIL below the registrable domain may be an unreachable zone cut: guessing the parent zone would be wrong. */
    @Test
    void zoneCutLookupFailed_dnssecAndSoaAreUnknown() throws Exception {
        soa("example.com");
        dnskey("example.com");
        failing = key -> key.equals("eu.example.com SOA") || key.equals("eu.example.com NS");

        DnsRecords records = fetcher.fetch("app.eu.example.com");

        assertThat(records.coverage().isUnknown(DnsCheck.DNSKEY)).isTrue();
        assertThat(records.coverage().isUnknown(DnsCheck.SOA)).isTrue();
        assertThat(records.coverage().isUnknown(DnsCheck.ZONE_CUT)).isTrue();
        assertThat(asked).doesNotContain("example.com DNSKEY");
    }

    /** NS answering while SOA fails is a zone with refusing nameservers - still a zone cut, and the lame-delegation case. */
    @Test
    void soaFailedButNsOwned_isTheZoneApex() throws Exception {
        soa("example.com");
        dnskey("example.com");
        failing = key -> key.equals("eu.example.com SOA");
        answers.put("eu.example.com NS", Answer.records(
                List.of(new NSRecord(name("eu.example.com"), DClass.IN, 300, name("ns1.example.net"))), PUBLIC));

        DnsRecords records = fetcher.fetch("app.eu.example.com");

        assertThat(records.zoneApex()).isEqualTo("eu.example.com");
        assertThat(records.coverage().isUnknown(DnsCheck.ZONE_CUT)).isFalse();
        assertThat(records.coverage().isUnknown(DnsCheck.SOA)).isTrue();
        assertThat(asked).contains("eu.example.com DNSKEY");
    }

    /** A CNAME'd target's SOA query returns the alias target's SOA under another owner - not a zone apex. */
    @Test
    void soaOwnedByAnotherName_isNotTreatedAsTheApex() throws Exception {
        soa("example.com");
        dnskey("example.com");
        answers.put("app.example.com SOA", answers.get("example.com SOA"));

        DnsRecords records = fetcher.fetch("app.example.com");

        assertThat(records.zoneApex()).isEqualTo("example.com");
        assertThat(records.dnskeyPresent()).isTrue();
    }

    @Test
    void subdomainSoaRules_readTheZoneApexSoa() throws Exception {
        soa("example.com");

        DnsRecords records = fetcher.fetch("app.example.com");

        assertThat(records.soaSerial()).isEqualTo(2026010101L);
    }

    @Test
    void subdomainTarget_bimiFallsBackToTheOrganizationalDomain() throws Exception {
        txt("default._bimi.example.com", "v=BIMI1; l=https://example.com/logo.svg");

        DnsRecords records = fetcher.fetch("app.example.com");

        assertThat(records.bimiTxtPresent()).isTrue();
        assertThat(ruleIds("app.example.com", records)).doesNotContain("EMAIL_BIMI_ABSENT");
    }

    /** foo.github.io is its own organizational domain: another organisation's DMARC is not inherited. */
    @Test
    void privateSuffixTarget_doesNotInheritThePlatformsDmarc() throws Exception {
        answers.put("foo.github.io NS", answers.get("example.com NS"));
        txt("_dmarc.github.io", "v=DMARC1; p=reject; rua=mailto:d@github.io");

        DnsRecords records = fetcher.fetch("foo.github.io");

        assertThat(records.dmarcOrgDomain()).isNull();
        assertThat(asked).doesNotContain("_dmarc.github.io TXT");
        assertThat(ruleIds("foo.github.io", records)).contains("DNS_DMARC_MISSING");
    }
}
