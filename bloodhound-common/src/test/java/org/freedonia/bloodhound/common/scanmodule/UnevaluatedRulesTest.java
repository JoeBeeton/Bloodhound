package org.freedonia.bloodhound.common.scanmodule;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class UnevaluatedRulesTest {

    @Test
    void readsTheListedRuleIds() {
        assertEquals(
                Set.of("DNS_DMARC_MISSING", "DNS_CAA_MISSING"),
                UnevaluatedRules.from(Map.of("unevaluatedRules", List.of("DNS_DMARC_MISSING", "DNS_CAA_MISSING"))));
    }

    /** An older worker, or a module that evaluated everything, protects nothing. */
    @Test
    void absentOrMalformed_isEmpty() {
        assertTrue(UnevaluatedRules.from(null).isEmpty());
        assertTrue(UnevaluatedRules.from(Map.of()).isEmpty());
        assertTrue(UnevaluatedRules.from(Map.of("unevaluatedRules", "DNS_DMARC_MISSING")).isEmpty());
        assertEquals(Set.of("A"), UnevaluatedRules.from(Map.of("unevaluatedRules", Arrays.asList("A", null, " "))));
    }

    @Test
    void byHost_readsAndNormalisesHostnames() {
        Map<String, Object> metadata = Map.of(
                "unevaluatedRulesByHost",
                Map.of("WWW.Example.com.", List.of("HEADER_CSP_MISSING"), "api.example.com", List.of()));
        assertEquals(Map.of("www.example.com", Set.of("HEADER_CSP_MISSING")), UnevaluatedRules.byHostFrom(metadata));
    }

    @Test
    void byHost_absentOrMalformed_isEmpty() {
        assertTrue(UnevaluatedRules.byHostFrom(null).isEmpty());
        assertTrue(UnevaluatedRules.byHostFrom(Map.of("unevaluatedRulesByHost", List.of("x"))).isEmpty());
        assertTrue(UnevaluatedRules.byHostFrom(Map.of("unevaluatedRulesByHost", Map.of("a.example.com", "R"))).isEmpty());
        // The rule-wide key is a different contract and is not read as per-host.
        assertTrue(UnevaluatedRules.byHostFrom(Map.of("unevaluatedRules", List.of("R"))).isEmpty());
    }
}
