package org.freedonia.bloodhound.server.compound;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import org.freedonia.bloodhound.server.compound.CompoundPattern.TriggerGroup;
import org.freedonia.bloodhound.server.findings.Finding;

/**
 * Pure compound-risk pattern matching: a target's currently-OPEN primary
 * findings in, the set of dangerous co-occurrences (grouped by host) out.
 * No DB access here - CompoundRiskAnalysisService does the fetch/persist,
 * same fetch/pure-logic/persist split used throughout this codebase (see
 * ScoringEngine, FindingReconciler).
 *
 * <p>Findings are joined per <i>host</i>, not per literal affected_asset
 * string: modules report the same host as {@code host}, {@code host:port},
 * {@code host: TLSv1}, {@code _dmarc.host} or a full URL (see
 * {@link AssetHostKey}), and joining on the raw string meant a credential
 * leak on {@code host} could never meet an unauthenticated Redis on
 * {@code host:6379} - COMPOUND_CREDENTIAL_TO_DATA_PIVOT could not fire at
 * all. The compound finding itself is reported against that host key; each
 * contributing finding keeps its own original asset in the evidence.
 *
 * <p>Deliberately a small, curated set of high-confidence patterns (5, not
 * an exhaustive combinatorial sweep of every possible rule_id pairing) -
 * same "bounded catalog" discipline as the exposure-probe list and the
 * weak-cipher-suite list. A pattern fires on one host only when every one
 * of its {@link CompoundPattern.TriggerGroup}s matches at least one
 * <i>distinct</i> finding on that host - no single finding may satisfy two
 * groups of the same pattern, which is what makes a "any other Critical/High
 * finding" style group (pattern 2) safe to combine with a specific trigger
 * without the trigger trivially matching itself.
 */
public final class CompoundRiskEngine {

    private CompoundRiskEngine() {}

    /**
     * Leaked secrets or source that hand an attacker something to use. Every one of these is a
     * file the exposure module read and content-matched, not a guessed path.
     */
    static final Set<String> CREDENTIAL_OR_SOURCE_LEAK_RULES = Set.of(
            "EXPOSURE_ENV_FILE",
            "EXPOSURE_AWS_CREDENTIALS",
            "EXPOSURE_GIT_CONFIG",
            "EXPOSURE_SVN_ENTRIES",
            "EXPOSURE_LIVE_SECRET_DETECTED",
            "EXPOSURE_DOTNET_CONFIG_FILE",
            "EXPOSURE_SSH_PRIVATE_KEY",
            "EXPOSURE_ACTUATOR_ENV",
            "EXPOSURE_ACTUATOR_HEAPDUMP",
            "EXPOSURE_SQL_DUMP_FILE",
            "EXPOSURE_BACKUP_ARCHIVE");

    /**
     * Data stores and admin APIs whose probe got a real, protocol-specific answer that only an
     * unauthenticated (or default-credential) instance gives. Deliberately no bare open-port
     * rules: PORT_UNEXPECTED_OPEN_ADMIN_SERVICE and NETWORK_MEMCACHED_EXPOSED only prove a TCP
     * handshake, which says nothing about whether the service behind it lets anyone in - and the
     * pattern's description claims exactly that.
     */
    static final Set<String> UNAUTHENTICATED_DATA_SERVICE_RULES = Set.of(
            "EXPOSURE_REDIS_UNAUTH",
            "EXPOSURE_ELASTICSEARCH_UNAUTH",
            "EXPOSURE_ETCD_UNAUTH",
            "EXPOSURE_COUCHDB_ADMIN_PARTY",
            "EXPOSURE_MONGO_EXPRESS_UNAUTH",
            "EXPOSURE_CONSUL_UNAUTH",
            "EXPOSURE_SOLR_ADMIN_UNAUTH",
            "EXPOSURE_KUBERNETES_API_UNAUTH",
            "EXPOSURE_KUBECTL_PROXY_UNAUTH",
            "EXPOSURE_RABBITMQ_DEFAULT_CREDS");

    /** The Docker Engine API answering without client authentication, plain (2375) or TLS (2376). */
    static final Set<String> DOCKER_API_RULES = Set.of("EXPOSURE_DOCKER_API", "EXPOSURE_DOCKER_API_TLS");

    /** Docker's own API ports: anything else reported on them is the same Docker exposure seen another way. */
    private static final Set<Integer> DOCKER_API_PORTS = Set.of(2375, 2376);

    /**
     * Consoles an operator logs into or drives directly. The path-based ones are probed at
     * https://host/..., so the host's TLS findings describe the very transport they are served
     * over. EXPOSURE_JENKINS_SCRIPT_CONSOLE_UNAUTH is the same Jenkins console checked on
     * Jenkins's own port (8080) rather than the plain-host EXPOSURE_JENKINS_SCRIPT probe's - a
     * distinct rule_id (see that probe's own comment for why they can't share one), but the same
     * admin-console risk. Other alt-port consoles (pgAdmin :5050, Grafana :3000, Mongo Express
     * :8081) are left out: their probes run over plain HTTP on their own port, so a TLS weakness
     * on the host's HTTPS endpoint says nothing new about how they are reached.
     */
    static final Set<String> ADMIN_CONSOLE_RULES = Set.of(
            "EXPOSURE_JENKINS_SCRIPT",
            "EXPOSURE_JENKINS_SCRIPT_CONSOLE_UNAUTH",
            "EXPOSURE_PHPMYADMIN",
            "EXPOSURE_KIBANA_UNAUTH",
            "EXPOSURE_ADMINER",
            "EXPOSURE_SPRING_BOOT_H2_CONSOLE");

    /**
     * Transport an on-path attacker can actually read or rewrite: a certificate a browser would
     * reject (so users are trained to click through), a legacy protocol, or cleartext HTTP that
     * is never upgraded. TLS_NO_HSTS is deliberately not here: nearly every host lacks HSTS, so
     * with it this compound fired on practically every admin-console finding and said nothing
     * the console finding didn't already say. TLS_CERT_CHAIN_INCOMPLETE is not here either: the
     * certificate is valid and publicly trusted, browsers complete the chain themselves without a
     * warning (nobody learns to click through), and clients that cannot complete it refuse to
     * connect rather than connecting insecurely - nothing an on-path attacker can use.
     */
    static final Set<String> INTERCEPTABLE_TRANSPORT_RULES = Set.of(
            "TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN",
            "TLS_CERT_EXPIRED",
            "TLS_CERT_HOSTNAME_MISMATCH",
            "TLS_WEAK_PROTOCOL_SUPPORTED",
            "TLS_POODLE_VULNERABLE",
            "HTTP_NO_HTTPS_REDIRECT");

    private static Predicate<Finding> ruleIdIn(Set<String> ruleIds) {
        return f -> ruleIds.contains(f.ruleId());
    }

    private static boolean isCriticalOrHigh(Finding f) {
        return "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity());
    }

    /** Same Docker API exposure seen another way: the other Docker rule, or any finding on a Docker API port. */
    private static boolean isDockerApiExposure(Finding f) {
        if (DOCKER_API_RULES.contains(f.ruleId())) {
            return true;
        }
        Integer port = AssetHostKey.port(f.affectedAsset());
        return port != null && DOCKER_API_PORTS.contains(port);
    }

    public static final List<CompoundPattern> PATTERNS = List.of(
            new CompoundPattern(
                    "COMPOUND_CREDENTIAL_TO_DATA_PIVOT",
                    "CRITICAL",
                    "Exposed credentials with a reachable path to data",
                    "This host leaks credentials or source (for example an exposed .env or "
                            + "config file, cloud or SSH keys, a heap dump, or a full .git checkout) "
                            + "AND separately exposes a database or admin service that was confirmed "
                            + "to answer without authentication on the same host. Neither finding "
                            + "alone hands over everything - together they're close to a complete "
                            + "credential-to-data pivot: an attacker doesn't need to guess or crack "
                            + "anything, just read the leaked secret and connect to the open service "
                            + "right next to it.",
                    List.of(
                            new TriggerGroup("exposed credentials or source", ruleIdIn(CREDENTIAL_OR_SOURCE_LEAK_RULES)),
                            new TriggerGroup(
                                    "unauthenticated data/admin service",
                                    ruleIdIn(UNAUTHENTICATED_DATA_SERVICE_RULES)))),
            new CompoundPattern(
                    "COMPOUND_CONTAINER_ESCAPE_AMPLIFICATION",
                    "CRITICAL",
                    "Exposed Docker API alongside another serious finding",
                    "An unauthenticated Docker Engine API is already close to full host "
                            + "compromise on its own (it can create, run, and mount volumes into "
                            + "containers). A second, unrelated Critical or High finding on the same "
                            + "host means whatever that finding exposes - credentials, another service, "
                            + "a misconfiguration - can very plausibly be reached or escalated from "
                            + "inside a container the Docker API lets an attacker spin up.",
                    List.of(
                            new TriggerGroup("exposed Docker API", ruleIdIn(DOCKER_API_RULES)),
                            // Must be a genuinely different issue: the plain and TLS Docker probes
                            // both firing, or a port rule/nuclei hit on 2375/2376, is one Docker API
                            // counted twice - now that findings join per host, those would
                            // otherwise satisfy this group on their own.
                            new TriggerGroup(
                                    "another Critical/High finding",
                                    f -> isCriticalOrHigh(f) && !isDockerApiExposure(f)))),
            new CompoundPattern(
                    "COMPOUND_INTERCEPTABLE_ADMIN_ACCESS",
                    "HIGH",
                    "Admin console reachable over weak or untrusted transport",
                    "An exposed admin console (for example a Jenkins script console, phpMyAdmin, "
                            + "Adminer, or an unauthenticated Kibana) is bad enough on its own. On this "
                            + "host it's also reachable over a connection that isn't safely encrypted - "
                            + "an untrusted, expired, or mismatched certificate, a legacy TLS/SSL "
                            + "protocol still accepted, or plain HTTP that is never redirected to "
                            + "HTTPS - meaning credentials typed into that console are at real risk of "
                            + "interception in transit, not just abuse once reached.",
                    List.of(
                            new TriggerGroup("exposed admin console", ruleIdIn(ADMIN_CONSOLE_RULES)),
                            new TriggerGroup("interceptable transport", ruleIdIn(INTERCEPTABLE_TRANSPORT_RULES)))),
            new CompoundPattern(
                    "COMPOUND_ACTIVELY_EXPLOITED_EXPOSURE",
                    "CRITICAL",
                    "Actively-exploited software on an already-exposed host",
                    "The fingerprinted software on this asset has a CVE confirmed by CISA's "
                            + "Known Exploited Vulnerabilities catalog to be under active exploitation "
                            + "in the wild right now - not just theoretically vulnerable. Finding that "
                            + "on a host that also has a separate exposure/misconfiguration finding is "
                            + "the highest-confidence \"this will actually get hit\" signal Bloodhound "
                            + "can produce: real attackers are actively scanning for exactly this CVE.",
                    List.of(
                            new TriggerGroup(
                                    "actively-exploited CVE (CISA KEV)",
                                    ruleIdIn(Set.of("TECH_KNOWN_EXPLOITED_VULNERABILITY"))),
                            // Every TECH_* rule (KEV, known CVE, EOL, EOL-approaching) is derived
                            // from the same version fingerprint as the KEV finding and shares its
                            // EXPOSURE category, so without the prefix exclusion "End-of-life
                            // jQuery 1.11" satisfied this group for "KEV CVE in jQuery 1.11" -
                            // one old library counted twice and reported as a CRITICAL chain.
                            // That was every open instance of this rule in prod.
                            new TriggerGroup(
                                    "separate exposure finding on the same asset",
                                    f -> "EXPOSURE".equals(f.category()) && !f.ruleId().startsWith("TECH_")))),
            new CompoundPattern(
                    "COMPOUND_SOURCE_AND_CREDENTIAL_EXPOSURE",
                    "CRITICAL",
                    "Full source checkout exposed alongside live credentials",
                    "This asset exposes both a full .git checkout (enabling reconstruction of the "
                            + "entire source repository) and a live .env file with application "
                            + "secrets. Together that's close to a complete compromise kit handed "
                            + "directly to an attacker: the application's own code to study, plus the "
                            + "credentials to run it against production.",
                    List.of(
                            new TriggerGroup("exposed .git checkout", ruleIdIn(Set.of("EXPOSURE_GIT_CONFIG"))),
                            new TriggerGroup("exposed .env file", ruleIdIn(Set.of("EXPOSURE_ENV_FILE"))))));

    /**
     * Every rule_id a pattern names explicitly (ACTIVELY_EXPLOITED and SOURCE_AND_CREDENTIAL's
     * single ids included), so a test can check each one against the seeded catalog - a typo here
     * silently makes a trigger group unmatchable.
     */
    static Set<String> referencedRuleIds() {
        Set<String> ids = new TreeSet<>();
        ids.addAll(CREDENTIAL_OR_SOURCE_LEAK_RULES);
        ids.addAll(UNAUTHENTICATED_DATA_SERVICE_RULES);
        ids.addAll(DOCKER_API_RULES);
        ids.addAll(ADMIN_CONSOLE_RULES);
        ids.addAll(INTERCEPTABLE_TRANSPORT_RULES);
        ids.add("TECH_KNOWN_EXPLOITED_VULNERABILITY");
        PATTERNS.forEach(p -> ids.add(p.ruleId()));
        return ids;
    }

    /**
     * Evaluates every pattern against every host among {@code openFindings}, excluding any
     * already-COMPOUND-category finding from consideration (a compound finding must never itself
     * become another pattern's trigger). Findings with no usable asset are skipped rather than
     * all being lumped together under one empty key.
     */
    public static List<CompoundMatch> evaluate(List<Finding> openFindings) {
        Map<String, List<Finding>> byHost = openFindings.stream()
                .filter(f -> !"COMPOUND".equals(f.category()))
                .filter(f -> !AssetHostKey.host(f.affectedAsset()).isEmpty())
                .collect(Collectors.groupingBy(
                        f -> AssetHostKey.host(f.affectedAsset()), LinkedHashMap::new, Collectors.toList()));

        List<CompoundMatch> matches = new ArrayList<>();
        for (Map.Entry<String, List<Finding>> entry : byHost.entrySet()) {
            String host = entry.getKey();
            List<Finding> hostFindings = entry.getValue();
            for (CompoundPattern pattern : PATTERNS) {
                matchPattern(pattern, host, hostFindings).ifPresent(matches::add);
            }
        }
        return matches;
    }

    private static java.util.Optional<CompoundMatch> matchPattern(
            CompoundPattern pattern, String host, List<Finding> hostFindings) {
        Set<java.util.UUID> used = new HashSet<>();
        List<Finding> contributing = new ArrayList<>();
        for (TriggerGroup group : pattern.requiredGroups()) {
            Finding match = hostFindings.stream()
                    .filter(f -> !used.contains(f.id()))
                    .filter(group.matches())
                    .findFirst()
                    .orElse(null);
            if (match == null) {
                return java.util.Optional.empty();
            }
            used.add(match.id());
            contributing.add(match);
        }
        return java.util.Optional.of(new CompoundMatch(pattern, host, contributing));
    }
}
