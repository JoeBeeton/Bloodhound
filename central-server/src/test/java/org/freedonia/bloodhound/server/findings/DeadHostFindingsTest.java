package org.freedonia.bloodhound.server.findings;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Exact-host matching and the exemptions for closing findings on a host that no longer resolves. */
class DeadHostFindingsTest {

    private static final String DEAD = "old.example.com";

    @ParameterizedTest
    @ValueSource(strings = {
        "old.example.com",
        "OLD.Example.COM.",
        "old.example.com:443",
        "old.example.com: sessionid",
        "old.example.com: TLSv1",
        "old.example.com (nginx)",
        "old.example.com (nginx 1.25.3)",
        "https://old.example.com",
        "https://old.example.com/",
        "http://old.example.com:8080/admin",
        "https://old.example.com/path/to?x=1#frag",
        "https://user:pass@old.example.com/login",
    })
    void assetsNamingTheDeadHost_match(String asset) {
        assertThat(DeadHostFindings.closes("NUCLEI_SCAN", "NUCLEI_some-template", asset, DEAD)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "not-old.example.com",
        "xold.example.com",
        "old.example.com.evil.test",
        "https://old.example.com.evil.test/",
        "a.old.example.com",
        "https://cdn.example.net/old.example.com",
        "https://cdn.example.net/assets?host=old.example.com",
        "https://cdn.example.net#old.example.com",
        "https://old.example.com@evil.example.net/",
        "example.com",
        "_dmarc.old.example.com",
        // no recognisable host: never matched
        "sessionid",
        "",
        "   ",
    })
    void otherHostsAndUndeterminableAssets_doNotMatch(String asset) {
        assertThat(DeadHostFindings.closes("NUCLEI_SCAN", "NUCLEI_some-template", asset, DEAD)).isFalse();
    }

    @Test
    void nullAsset_doesNotMatch() {
        assertThat(DeadHostFindings.closes("NUCLEI_SCAN", "NUCLEI_x", null, DEAD)).isFalse();
        assertThat(DeadHostFindings.hostOf(null)).isNull();
    }

    @Test
    void everyResolutionDependentOrHostDataDerivedModule_isEligible() {
        for (String module : List.of(
                "HTTP_HEADERS", "TLS_ANALYSIS", "PORT_SCAN_LIGHT", "PORT_SCAN_DEEP", "ZAP_ACTIVE_SCAN", "NUCLEI_SCAN",
                "EXPOSURE_CHECKS", "TECH_FINGERPRINT", "CVE_CORRELATION", "EOL_CORRELATION", "BOTNET_CORRELATION")) {
            assertThat(DeadHostFindings.closes(module, "SOME_RULE", DEAD, DEAD)).as(module).isTrue();
        }
    }

    @Test
    void modulesWhoseFindingsDoNotNeedTheHostToAnswer_areNeverEligible() {
        for (String module : List.of(
                "SUBDOMAIN_ENUM", "SUBDOMAIN_TAKEOVER_CHECK", "DNS_POSTURE", "DNS_ZONE_EXPLOIT",
                "COMPOUND_ANALYSIS", "DOCUMENT_METADATA", "WHOIS",
                "BREACH_CORRELATION", "TYPOSQUAT_MONITOR", "BUCKET_BRUTE_FORCE", "GITHUB_SECRET_SEARCH")) {
            assertThat(DeadHostFindings.closes(module, "SOME_RULE", DEAD, DEAD)).as(module).isFalse();
        }
        assertThat(DeadHostFindings.closes(null, "SOME_RULE", DEAD, DEAD)).isFalse();
    }

    @Test
    void technologyFindings_matchTheirHostExactly() {
        assertThat(DeadHostFindings.closes("CVE_CORRELATION", "TECH_KNOWN_CVE", "old.example.com (nginx 1.25.3)", DEAD))
                .isTrue();
        assertThat(DeadHostFindings.closes("EOL_CORRELATION", "TECH_EOL_SOFTWARE_DETECTED", "old.example.com (php)", DEAD))
                .isTrue();
        assertThat(DeadHostFindings.closes("BOTNET_CORRELATION", "NETWORK_IP_KNOWN_BOTNET_C2", "old.example.com (192.0.2.7)", DEAD))
                .isTrue();
        assertThat(DeadHostFindings.closes("CVE_CORRELATION", "TECH_KNOWN_CVE", "not-old.example.com (nginx 1.25.3)", DEAD))
                .isFalse();
        assertThat(DeadHostFindings.closes("CVE_CORRELATION", "TECH_KNOWN_CVE", "www.example.com (old.example.com 1.0)", DEAD))
                .isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "SUBDOMAIN_STALE_NOT_RESOLVING",
        "SUBDOMAIN_DANGLING_CNAME",
        "SUBDOMAIN_NS_DELEGATION_TAKEOVER",
        "DNS_MX_TO_DANGLING_HOST",
        "DNS_SPF_INCLUDE_DANGLING",
        "NUCLEI_aws-bucket-takeover",
        "NUCLEI_azure-takeover-detection",
        "NUCLEI_detect-dangling-cname",
    })
    void takeoverAndDanglingRules_stayOpenEvenFromEligibleModules(String ruleId) {
        assertThat(DeadHostFindings.closes("NUCLEI_SCAN", ruleId, "https://old.example.com/", DEAD)).isFalse();
    }
}
