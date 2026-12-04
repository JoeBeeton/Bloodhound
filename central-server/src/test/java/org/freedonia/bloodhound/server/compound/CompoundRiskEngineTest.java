package org.freedonia.bloodhound.server.compound;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.UUID;
import org.freedonia.bloodhound.server.findings.Finding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CompoundRiskEngineTest {

    private static Finding finding(String ruleId, String severity, String category, String asset) {
        UUID run = UUID.randomUUID();
        return new Finding(
                UUID.randomUUID(),
                "bh-test-1",
                run,
                UUID.randomUUID(),
                "SOME_MODULE",
                ruleId,
                severity,
                category,
                "title",
                "description",
                "{}",
                asset,
                run,
                "OPEN",
                null,
                Instant.now(),
                Instant.now(),
                null);
    }

    @Test
    void credentialToDataPivot_firesWhenBothGroupsPresentOnSameAsset() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", "api.example.com"),
                finding("EXPOSURE_REDIS_UNAUTH", "CRITICAL", "EXPOSURE", "api.example.com"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches).hasSize(1);
        CompoundMatch match = matches.get(0);
        assertThat(match.pattern().ruleId()).isEqualTo("COMPOUND_CREDENTIAL_TO_DATA_PIVOT");
        assertThat(match.affectedAsset()).isEqualTo("api.example.com");
        assertThat(match.contributingFindings()).hasSize(2);
    }

    @Test
    void credentialToDataPivot_doesNotFireWithOnlyOneGroupPresent() {
        List<Finding> findings = List.of(finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", "api.example.com"));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    @Test
    void credentialToDataPivot_doesNotFireAcrossDifferentAssets() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", "api.example.com"),
                finding("EXPOSURE_REDIS_UNAUTH", "CRITICAL", "EXPOSURE", "db.example.com:6379"));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    @Test
    void containerEscapeAmplification_firesWithDockerApiPlusAnotherCriticalFinding() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_DOCKER_API", "CRITICAL", "EXPOSURE", "host.example.com"),
                finding("TLS_CERT_EXPIRED", "CRITICAL", "TLS", "host.example.com"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches).anySatisfy(
                m -> assertThat(m.pattern().ruleId()).isEqualTo("COMPOUND_CONTAINER_ESCAPE_AMPLIFICATION"));
    }

    @Test
    void containerEscapeAmplification_singleDockerApiFindingCannotSatisfyBothGroupsByItself() {
        // EXPOSURE_DOCKER_API is itself Critical severity in the real catalog - proves group B's
        // exclusion of the trigger rule_id is load-bearing, not just a documentation comment.
        List<Finding> findings = List.of(finding("EXPOSURE_DOCKER_API", "CRITICAL", "EXPOSURE", "host.example.com"));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    @Test
    void activelyExploitedExposure_doesNotSelfTrigger_kevFindingAloneNotEnoughDespiteSameCategory() {
        // TECH_KNOWN_EXPLOITED_VULNERABILITY's own category is EXPOSURE, same as group B's
        // predicate - proves the explicit ruleId exclusion in group B is load-bearing.
        List<Finding> findings =
                List.of(finding("TECH_KNOWN_EXPLOITED_VULNERABILITY", "CRITICAL", "EXPOSURE", "host.example.com"));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {"TECH_EOL_SOFTWARE_DETECTED", "TECH_EOL_APPROACHING", "TECH_KNOWN_CVE"})
    void activelyExploitedExposure_otherFingerprintFindingsAreNotASeparateExposure(String sameFingerprintRule) {
        // Prod shape: "Actively exploited vulnerability in jQuery 1.11" + "End-of-life jQuery 1.11"
        // on one host is one old library, not a KEV CVE on an already-exposed host.
        List<Finding> findings = List.of(
                finding("TECH_KNOWN_EXPLOITED_VULNERABILITY", "CRITICAL", "EXPOSURE", "host.example.com"),
                finding(sameFingerprintRule, "MEDIUM", "EXPOSURE", "host.example.com"));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    @Test
    void activelyExploitedExposure_firesWithKevFindingPlusSeparateExposureFinding() {
        List<Finding> findings = List.of(
                finding("TECH_KNOWN_EXPLOITED_VULNERABILITY", "CRITICAL", "EXPOSURE", "host.example.com"),
                finding("EXPOSURE_SWAGGER_UI", "MEDIUM", "EXPOSURE", "host.example.com"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches).anySatisfy(
                m -> assertThat(m.pattern().ruleId()).isEqualTo("COMPOUND_ACTIVELY_EXPLOITED_EXPOSURE"));
    }

    @Test
    void multipleDistinctPatternsCanFireSimultaneouslyOnTheSameAsset() {
        // GIT_CONFIG + ENV_FILE + an unauthenticated Elasticsearch together should fire BOTH
        // COMPOUND_CREDENTIAL_TO_DATA_PIVOT (git-config satisfies the credentials group) AND
        // COMPOUND_SOURCE_AND_CREDENTIAL_EXPOSURE (git-config + env-file specifically) -
        // legitimately two different attack narratives from the same underlying findings.
        List<Finding> findings = List.of(
                finding("EXPOSURE_GIT_CONFIG", "CRITICAL", "EXPOSURE", "api.example.com"),
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", "api.example.com"),
                finding("EXPOSURE_ELASTICSEARCH_UNAUTH", "CRITICAL", "EXPOSURE", "api.example.com:9200"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches.stream().map(m -> m.pattern().ruleId()))
                .contains("COMPOUND_CREDENTIAL_TO_DATA_PIVOT", "COMPOUND_SOURCE_AND_CREDENTIAL_EXPOSURE");
    }

    @Test
    void existingCompoundCategoryFindingsAreExcludedFromTriggeringFurtherPatterns() {
        // A finding already synthesized as a compound result (category COMPOUND) must never
        // itself count as a trigger for another pattern, even if its ruleId happens to match one -
        // this is what prevents compound findings from chaining into further compound findings.
        List<Finding> findings = List.of(
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "COMPOUND", "api.example.com"),
                finding("EXPOSURE_REDIS_UNAUTH", "CRITICAL", "EXPOSURE", "api.example.com:6379"));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    @Test
    void interceptableAdminAccess_firesWithAdminConsolePlusWeakTls() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_PHPMYADMIN", "HIGH", "EXPOSURE", "legacy.example.com"),
                finding("TLS_WEAK_PROTOCOL_SUPPORTED", "HIGH", "TLS", "legacy.example.com"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches).anySatisfy(
                m -> assertThat(m.pattern().ruleId()).isEqualTo("COMPOUND_INTERCEPTABLE_ADMIN_ACCESS"));
    }

    @Test
    void interceptableAdminAccess_firesWithJenkinsOwnPortVariantPlusWeakTls() {
        // EXPOSURE_JENKINS_SCRIPT_CONSOLE_UNAUTH (Jenkins checked on its own dedicated port 8080)
        // is a distinct rule_id from the plain-host EXPOSURE_JENKINS_SCRIPT probe, but the same
        // admin-console risk this pattern exists to catch either way.
        List<Finding> findings = List.of(
                finding("EXPOSURE_JENKINS_SCRIPT_CONSOLE_UNAUTH", "CRITICAL", "EXPOSURE", "ci.example.com:8080"),
                finding("TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN", "HIGH", "TLS", "ci.example.com:8080"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches).anySatisfy(
                m -> assertThat(m.pattern().ruleId()).isEqualTo("COMPOUND_INTERCEPTABLE_ADMIN_ACCESS"));
    }

    @Test
    void sourceAndCredentialExposure_firesWithGitConfigAndEnvFileTogether() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_GIT_CONFIG", "CRITICAL", "EXPOSURE", "old.example.com"),
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", "old.example.com"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches).anySatisfy(
                m -> assertThat(m.pattern().ruleId()).isEqualTo("COMPOUND_SOURCE_AND_CREDENTIAL_EXPOSURE"));
    }

    @Test
    void noPatternsFireOnCompletelyUnrelatedFindings() {
        List<Finding> findings = List.of(
                finding("HEADER_CSP_MISSING", "MEDIUM", "HEADERS", "host.example.com"),
                finding("DNS_SPF_MISSING", "HIGH", "DNS", "host.example.com"));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    private static List<String> firedRuleIds(List<Finding> findings) {
        return CompoundRiskEngine.evaluate(findings).stream()
                .map(m -> m.pattern().ruleId())
                .toList();
    }

    // --- joining across the asset formats different modules emit for one host ---

    @Test
    void credentialToDataPivot_joinsBareHostCredentialWithHostPortService() {
        // Before host-key joining this pattern could never fire: credential leaks are reported on
        // "host", every unauthenticated-service probe on "host:port".
        List<Finding> findings = List.of(
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", "api.example.com"),
                finding("EXPOSURE_REDIS_UNAUTH", "CRITICAL", "EXPOSURE", "api.example.com:6379"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches).hasSize(1);
        CompoundMatch match = matches.get(0);
        assertThat(match.pattern().ruleId()).isEqualTo("COMPOUND_CREDENTIAL_TO_DATA_PIVOT");
        assertThat(match.affectedAsset()).isEqualTo("api.example.com");
        // Contributing findings keep their own original assets.
        assertThat(match.contributingFindings().stream().map(Finding::affectedAsset))
                .containsExactly("api.example.com", "api.example.com:6379");
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "EXPOSURE_LIVE_SECRET_DETECTED",
        "EXPOSURE_DOTNET_CONFIG_FILE",
        "EXPOSURE_SSH_PRIVATE_KEY",
        "EXPOSURE_ACTUATOR_ENV",
        "EXPOSURE_ACTUATOR_HEAPDUMP",
        "EXPOSURE_SQL_DUMP_FILE",
        "EXPOSURE_BACKUP_ARCHIVE",
        "EXPOSURE_SVN_ENTRIES"
    })
    void credentialToDataPivot_newerCredentialLeakRulesCount(String credentialRule) {
        List<Finding> findings = List.of(
                finding(credentialRule, "CRITICAL", "EXPOSURE", "app.example.com"),
                finding("EXPOSURE_ETCD_UNAUTH", "CRITICAL", "EXPOSURE", "app.example.com:2379"));

        assertThat(firedRuleIds(findings)).contains("COMPOUND_CREDENTIAL_TO_DATA_PIVOT");
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "EXPOSURE_ELASTICSEARCH_UNAUTH:9200",
        "EXPOSURE_ETCD_UNAUTH:2379",
        "EXPOSURE_COUCHDB_ADMIN_PARTY:5984",
        "EXPOSURE_MONGO_EXPRESS_UNAUTH:8081",
        "EXPOSURE_CONSUL_UNAUTH:8500",
        "EXPOSURE_SOLR_ADMIN_UNAUTH:8983",
        "EXPOSURE_KUBERNETES_API_UNAUTH:6443",
        "EXPOSURE_KUBECTL_PROXY_UNAUTH:8001",
        "EXPOSURE_RABBITMQ_DEFAULT_CREDS:15672"
    })
    void credentialToDataPivot_protocolConfirmedServicesCount(String ruleAndPort) {
        String[] parts = ruleAndPort.split(":");
        List<Finding> findings = List.of(
                finding("EXPOSURE_AWS_CREDENTIALS", "CRITICAL", "EXPOSURE", "app.example.com"),
                finding(parts[0], "CRITICAL", "EXPOSURE", "app.example.com:" + parts[1]));

        assertThat(firedRuleIds(findings)).contains("COMPOUND_CREDENTIAL_TO_DATA_PIVOT");
    }

    @ParameterizedTest
    @ValueSource(strings = {"PORT_UNEXPECTED_OPEN_ADMIN_SERVICE", "NETWORK_MEMCACHED_EXPOSED"})
    void credentialToDataPivot_bareOpenPortIsNotAnUnauthenticatedService(String portRule) {
        // A TCP handshake on 5432/11211 says nothing about whether the service lets anyone in.
        List<Finding> findings = List.of(
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", "api.example.com"),
                finding(portRule, "HIGH", "NETWORK", "api.example.com:5432"));

        assertThat(firedRuleIds(findings)).doesNotContain("COMPOUND_CREDENTIAL_TO_DATA_PIVOT");
    }

    @Test
    void containerEscape_joinsDockerOnPortWithCriticalOnBareHost() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_DOCKER_API", "CRITICAL", "EXPOSURE", "build.example.com:2375"),
                finding("EXPOSURE_GIT_CONFIG", "CRITICAL", "EXPOSURE", "build.example.com"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches).singleElement().satisfies(m -> {
            assertThat(m.pattern().ruleId()).isEqualTo("COMPOUND_CONTAINER_ESCAPE_AMPLIFICATION");
            assertThat(m.affectedAsset()).isEqualTo("build.example.com");
        });
    }

    @Test
    void containerEscape_tlsDockerVariantIsATrigger() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_DOCKER_API_TLS", "CRITICAL", "EXPOSURE", "build.example.com:2376"),
                finding("TLS_CERT_EXPIRED", "CRITICAL", "TLS", "build.example.com"));

        assertThat(firedRuleIds(findings)).contains("COMPOUND_CONTAINER_ESCAPE_AMPLIFICATION");
    }

    @Test
    void containerEscape_plainAndTlsDockerProbesDoNotSatisfyEachOther() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_DOCKER_API", "CRITICAL", "EXPOSURE", "build.example.com:2375"),
                finding("EXPOSURE_DOCKER_API_TLS", "CRITICAL", "EXPOSURE", "build.example.com:2376"));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "build.example.com:2375",
        "build.example.com:2376",
        "https://build.example.com:2376/version"
    })
    void containerEscape_otherFindingOnTheDockerPortIsTheSameExposure(String dockerPortAsset) {
        List<Finding> findings = List.of(
                finding("EXPOSURE_DOCKER_API", "CRITICAL", "EXPOSURE", "build.example.com:2375"),
                finding("PORT_UNEXPECTED_OPEN_ADMIN_SERVICE", "HIGH", "NETWORK", dockerPortAsset));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    @Test
    void interceptableAdmin_joinsBareHostConsoleWithWeakProtocolSuffixAsset() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_PHPMYADMIN", "HIGH", "EXPOSURE", "legacy.example.com"),
                finding("TLS_WEAK_PROTOCOL_SUPPORTED", "HIGH", "TLS", "legacy.example.com: TLSv1"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches).singleElement().satisfies(m -> {
            assertThat(m.pattern().ruleId()).isEqualTo("COMPOUND_INTERCEPTABLE_ADMIN_ACCESS");
            assertThat(m.affectedAsset()).isEqualTo("legacy.example.com");
        });
    }

    @Test
    void interceptableAdmin_joinsJenkinsOwnPortWithBareHostCertFinding() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_JENKINS_SCRIPT_CONSOLE_UNAUTH", "CRITICAL", "EXPOSURE", "ci.example.com:8080"),
                finding("TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN", "HIGH", "TLS", "ci.example.com"));

        assertThat(firedRuleIds(findings)).contains("COMPOUND_INTERCEPTABLE_ADMIN_ACCESS");
    }

    @Test
    void interceptableAdmin_missingHstsAloneIsNotInterceptableTransport() {
        // Nearly every host lacks HSTS; with it the compound duplicated the console finding.
        List<Finding> findings = List.of(
                finding("EXPOSURE_JENKINS_SCRIPT", "CRITICAL", "EXPOSURE", "ci.example.com"),
                finding("TLS_NO_HSTS", "MEDIUM", "TLS", "ci.example.com"));

        assertThat(firedRuleIds(findings)).doesNotContain("COMPOUND_INTERCEPTABLE_ADMIN_ACCESS");
    }

    @Test
    void interceptableAdmin_incompleteChainIsNotInterceptableTransport() {
        // A valid, publicly trusted certificate: browsers complete the chain without a warning and
        // other clients refuse to connect - nothing for an on-path attacker.
        List<Finding> findings = List.of(
                finding("EXPOSURE_JENKINS_SCRIPT", "CRITICAL", "EXPOSURE", "ci.example.com"),
                finding("TLS_CERT_CHAIN_INCOMPLETE", "MEDIUM", "TLS", "ci.example.com"));

        assertThat(firedRuleIds(findings)).doesNotContain("COMPOUND_INTERCEPTABLE_ADMIN_ACCESS");
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "TLS_CERT_EXPIRED",
        "TLS_CERT_HOSTNAME_MISMATCH",
        "TLS_POODLE_VULNERABLE",
        "HTTP_NO_HTTPS_REDIRECT"
    })
    void interceptableAdmin_otherInterceptableTransportSignalsCount(String transportRule) {
        List<Finding> findings = List.of(
                finding("EXPOSURE_ADMINER", "HIGH", "EXPOSURE", "db-admin.example.com"),
                finding(transportRule, "HIGH", "TLS", "db-admin.example.com"));

        assertThat(firedRuleIds(findings)).contains("COMPOUND_INTERCEPTABLE_ADMIN_ACCESS");
    }

    @Test
    void activelyExploited_joinsKevOnBareHostWithExposureOnHostPort() {
        List<Finding> findings = List.of(
                finding("TECH_KNOWN_EXPLOITED_VULNERABILITY", "CRITICAL", "EXPOSURE", "www.example.com"),
                finding("EXPOSURE_ELASTICSEARCH_UNAUTH", "CRITICAL", "EXPOSURE", "www.example.com:9200"));

        assertThat(firedRuleIds(findings)).contains("COMPOUND_ACTIVELY_EXPLOITED_EXPOSURE");
    }

    /** TECH_* assets carry the technology as a label ("host (nginx)") so each technology is its own finding; the label must not stop them joining the host. */
    @Test
    void activelyExploited_joinsKevOnLabelledTechAssetWithExposureOnHostPort() {
        List<Finding> findings = List.of(
                finding("TECH_KNOWN_EXPLOITED_VULNERABILITY", "CRITICAL", "EXPOSURE", "www.example.com (nginx)"),
                finding("TECH_KNOWN_EXPLOITED_VULNERABILITY", "CRITICAL", "EXPOSURE", "www.example.com (jQuery 1.12.4)"),
                finding("EXPOSURE_ELASTICSEARCH_UNAUTH", "CRITICAL", "EXPOSURE", "www.example.com:9200"));

        List<CompoundMatch> matches = CompoundRiskEngine.evaluate(findings);

        assertThat(matches).filteredOn(m -> m.pattern().ruleId().equals("COMPOUND_ACTIVELY_EXPLOITED_EXPOSURE"))
                .singleElement()
                .satisfies(m -> assertThat(m.affectedAsset()).isEqualTo("www.example.com"));
    }

    @Test
    void sourceAndCredential_joinsCaseAndTrailingDotVariantsOfOneHost() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_GIT_CONFIG", "CRITICAL", "EXPOSURE", "Old.Example.com"),
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", "old.example.com."));

        assertThat(CompoundRiskEngine.evaluate(findings)).singleElement().satisfies(m -> {
            assertThat(m.pattern().ruleId()).isEqualTo("COMPOUND_SOURCE_AND_CREDENTIAL_EXPOSURE");
            assertThat(m.affectedAsset()).isEqualTo("old.example.com");
        });
    }

    @Test
    void noPatternJoinsAcrossTwoDifferentHostsInAnyFormat() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", "a.example.com"),
                finding("EXPOSURE_REDIS_UNAUTH", "CRITICAL", "EXPOSURE", "b.example.com:6379"),
                finding("EXPOSURE_DOCKER_API", "CRITICAL", "EXPOSURE", "c.example.com:2375"),
                finding("EXPOSURE_PHPMYADMIN", "HIGH", "EXPOSURE", "https://d.example.com/phpmyadmin/"),
                finding("TLS_WEAK_PROTOCOL_SUPPORTED", "HIGH", "TLS", "e.example.com: TLSv1"),
                finding("TECH_KNOWN_EXPLOITED_VULNERABILITY", "CRITICAL", "EXPOSURE", "f.example.com"),
                finding("EXPOSURE_GIT_CONFIG", "CRITICAL", "EXPOSURE", "g.example.com"),
                // a subdomain is a different host, not the same one
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", "sub.g.example.com"));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    @Test
    void findingsWithNoAssetAreSkippedNotLumpedTogether() {
        List<Finding> findings = List.of(
                finding("EXPOSURE_GIT_CONFIG", "CRITICAL", "EXPOSURE", null),
                finding("EXPOSURE_ENV_FILE", "CRITICAL", "EXPOSURE", " "));

        assertThat(CompoundRiskEngine.evaluate(findings)).isEmpty();
    }

    // --- guard: every rule_id the engine names must exist in the seeded catalog ---

    private static final Pattern CATALOG_ROW = Pattern.compile(
            "\\(\\s*'([A-Z][A-Z0-9_]+)'\\s*,\\s*'[A-Z_]+'\\s*,\\s*'(?:CRITICAL|HIGH|MEDIUM|LOW|INFO)'");

    @Test
    void everyReferencedRuleIdExistsInTheCatalogMigrations() throws IOException, URISyntaxException {
        Path migrations = Path.of(CompoundRiskEngineTest.class.getClassLoader().getResource("db/migration").toURI());
        Set<String> catalog = new TreeSet<>();
        try (Stream<Path> files = Files.list(migrations)) {
            for (Path file : files.filter(f -> f.toString().endsWith(".sql")).toList()) {
                Matcher m = CATALOG_ROW.matcher(Files.readString(file));
                while (m.find()) {
                    catalog.add(m.group(1));
                }
            }
        }
        assertThat(catalog).as("sanity: the catalog parse found the seeded rules").hasSizeGreaterThan(100);

        assertThat(catalog).containsAll(CompoundRiskEngine.referencedRuleIds());
    }
}
