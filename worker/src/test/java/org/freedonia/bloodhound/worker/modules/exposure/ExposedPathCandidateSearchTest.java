package org.freedonia.bloodhound.worker.modules.exposure;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Candidate-path selection: a rule's search ends at the first response matching that rule's own
 * signature, not at the first 200. Probes are simulated by path, so these run the exact selection
 * the fetcher runs, without a network.
 */
class ExposedPathCandidateSearchTest {

    private static final String HOST = "example.com";

    /** What an SPA serves for every path, the nonexistent baseline path included. */
    private static final String SPA_SHELL = "<!doctype html><html><div id=\"root\"></div><script src=\"/app.js\"></script></html>";

    /** A soft-404 that echoes the path, so it never equals the baseline body. */
    private static final String SOFT_404 = "<html><h1>Sorry, that page could not be found</h1></html>";

    private static final ProbeResponse SPA_BASELINE = new ProbeResponse(200, "text/html", null, SPA_SHELL);

    /**
     * One real positive body per multi-path rule. {@link #everyMultiPathRuleHasACase} keeps this
     * in step with the catalog, so a rule that gains a second candidate path also gains a test.
     */
    private static final Map<String, ProbeResponse> REAL_EXPOSURE = Map.ofEntries(
            Map.entry("EXPOSURE_ENV_FILE", text("text/plain", "APP_ENV=production\nDB_PASSWORD=hunter2\n")),
            Map.entry("EXPOSURE_SWAGGER_UI", text("application/json", "{\"openapi\":\"3.0.1\",\"paths\":{}}")),
            Map.entry("EXPOSURE_PHPMYADMIN", text("text/html", "<title>phpMyAdmin</title><input name=\"pma_username\">")),
            Map.entry("EXPOSURE_DIRECTORY_LISTING", text("text/html", "<title>Index of /images/</title>")),
            Map.entry("EXPOSURE_BACKUP_ARCHIVE", text("application/gzip", "\u001f�\u0008binary")),
            Map.entry("EXPOSURE_SQL_DUMP_FILE", text("application/sql", "-- PostgreSQL database dump\nSET x=1;\n")),
            Map.entry("EXPOSURE_PHP_INFO", text("text/html", "<html>phpinfo() PHP Version 8.3.1</html>")),
            Map.entry("EXPOSURE_SSH_PRIVATE_KEY", text("text/plain", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n")),
            Map.entry("EXPOSURE_SPRING_BOOT_H2_CONSOLE", text("text/html", "<title>H2 Console</title>Driver Class:")),
            Map.entry("EXPOSURE_LARAVEL_TELESCOPE", text("text/html", "<div id=\"telescope\" v-cloak></div>")),
            Map.entry("EXPOSURE_DOTNET_CONFIG_FILE", text("application/json", "{\"ConnectionStrings\":{\"Db\":\"x\"}}")),
            Map.entry("EXPOSURE_ADMINER", text("text/html", "<select name=\"auth[driver]\"></select>")),
            Map.entry("EXPOSURE_APACHE_SERVER_STATUS", text("text/html", "<h1>Apache Server Status for example.com</h1>")),
            Map.entry("EXPOSURE_NGINX_STUB_STATUS",
                    text("text/plain", "Active connections: 2\nserver accepts handled requests\n 1 1 1\n")));

    private static ProbeResponse text(String contentType, String body) {
        return new ProbeResponse(200, contentType, (long) body.length(), body);
    }

    private static ProbeResponse at(String path, int status, String contentType, String body) {
        return new ProbeResponse(status, contentType, body == null ? null : (long) body.length(), body,
                "https://" + HOST + path);
    }

    private static ProbeResponse at(String path, ProbeResponse template) {
        return new ProbeResponse(template.status(), template.contentType(), template.contentLength(), template.body(),
                "https://" + HOST + path);
    }

    private static ExposureProbeSpec spec(String ruleId) {
        return ExposedPathFetcher.CATALOG.stream()
                .filter(s -> s.ruleId().equals(ruleId))
                .findFirst()
                .orElseThrow();
    }

    static List<String> multiPathRules() {
        return ExposedPathFetcher.CATALOG.stream()
                .filter(s -> s.paths().size() > 1)
                .map(ExposureProbeSpec::ruleId)
                .toList();
    }

    /** Runs one rule's search through a fake host, recording which paths were requested. */
    private static ExposedPathDecisionLogic.CandidateSearch search(
            String ruleId, String baselineBody, List<String> requested, Function<String, ProbeResponse> host) {
        return ExposedPathDecisionLogic.firstPositive(ruleId, spec(ruleId).paths(), baselineBody, path -> {
            requested.add(path);
            return host.apply(path);
        });
    }

    @Test
    void everyCatalogRuleHasExactlyOneSignature() {
        assertThat(ExposedPathFetcher.CATALOG)
                .allSatisfy(s -> assertThat(ExposedPathDecisionLogic.hasSignature(s.ruleId()))
                        .as(s.ruleId())
                        .isTrue());
    }

    @Test
    void everyMultiPathRuleHasACase() {
        assertThat(REAL_EXPOSURE.keySet()).containsExactlyInAnyOrderElementsOf(multiPathRules());
    }

    /**
     * The defect: every earlier candidate answers 200 with something that is not the exposure -
     * the SPA shell (identical to the baseline) on the first, a soft-404 page and an ordinary page
     * on the rest - and only the LAST candidate carries the real signature. The old first-200 rule
     * stopped at the first candidate and the finding never fired.
     */
    @ParameterizedTest
    @MethodSource("multiPathRules")
    void catchAllOnEarlierCandidates_realExposureOnTheLastCandidate_firesAtThatPath(String ruleId) {
        List<String> paths = spec(ruleId).paths();
        String realPath = paths.get(paths.size() - 1);
        List<String> requested = new ArrayList<>();

        ExposedPathDecisionLogic.CandidateSearch search = search(ruleId, SPA_SHELL, requested, path -> {
            if (path.equals(realPath)) {
                return at(path, REAL_EXPOSURE.get(ruleId));
            }
            if (path.equals(paths.get(0))) {
                return at(path, 200, "text/html", SPA_SHELL);
            }
            return at(path, 200, "text/html", path.hashCode() % 2 == 0 ? SOFT_404 : "<html>our team</html>");
        });

        assertThat(search.positive()).isTrue();
        assertThat(requested).containsExactlyElementsOf(paths);
        assertThat(search.response().url()).isEqualTo("https://" + HOST + realPath);

        List<RawFinding> findings = ExposedPathDecisionLogic.decide(
                HOST, new ExposedPathFetchResult(SPA_BASELINE, Map.of(ruleId, search.response()), null));
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo(ruleId);
            assertThat(f.affectedAsset()).isEqualTo(HOST);
            assertThat(f.evidence()).containsEntry("url", "https://" + HOST + realPath);
        });
    }

    /** A real exposure on the first candidate still ends the search there - no extra requests. */
    @ParameterizedTest
    @MethodSource("multiPathRules")
    void realExposureOnTheFirstCandidate_stopsThere(String ruleId) {
        List<String> requested = new ArrayList<>();
        ExposedPathDecisionLogic.CandidateSearch search =
                search(ruleId, "not found", requested, path -> at(path, REAL_EXPOSURE.get(ruleId)));

        assertThat(search.positive()).isTrue();
        assertThat(search.requests()).isEqualTo(1);
        assertThat(requested).containsExactly(spec(ruleId).paths().get(0));
    }

    /** The baseline guard still holds on later candidates: a catch-all body that happens to contain signature text never fires. */
    @Test
    void catchAllBodyContainingSignatureText_stillSuppressedOnEveryCandidate() {
        String shell = "<html>Index of /static/ phpinfo() PHP Version</html>";
        List<String> requested = new ArrayList<>();
        ExposedPathDecisionLogic.CandidateSearch listing =
                search("EXPOSURE_DIRECTORY_LISTING", shell, requested, path -> at(path, 200, "text/html", shell));

        assertThat(listing.positive()).isFalse();
        assertThat(requested).hasSize(spec("EXPOSURE_DIRECTORY_LISTING").paths().size());
    }

    /**
     * A host that answers 200 with the same SPA shell for every path and has nothing exposed:
     * every catalog rule stays silent, and the request count is bounded by the catalog's total
     * candidate count - exactly what a host that 404s every candidate already costs.
     */
    @Test
    void catchAllHostWithNoExposure_silentAndRequestCountBounded() {
        AtomicInteger requests = new AtomicInteger();
        Map<String, ExposedPathDecisionLogic.CandidateSearch> searches = new HashMap<>();
        for (ExposureProbeSpec spec : ExposedPathFetcher.CATALOG) {
            searches.put(spec.ruleId(), ExposedPathDecisionLogic.firstPositive(
                    spec.ruleId(), spec.paths(), SPA_SHELL, path -> {
                        requests.incrementAndGet();
                        return at(path, 200, "text/html", SPA_SHELL);
                    }));
        }
        int totalCandidates = ExposedPathFetcher.CATALOG.stream().mapToInt(s -> s.paths().size()).sum();
        int notFoundHostCost = countRequests(path -> at(path, 404, "text/plain", "nope"), "nope");

        assertThat(requests.get()).isEqualTo(totalCandidates).isEqualTo(notFoundHostCost);
        // The current catalog: 55 rules, 92 candidate paths - one request per rule before this
        // fix, every candidate now. Pinned so a catalog change that inflates it is a visible decision.
        assertThat(ExposedPathFetcher.CATALOG).hasSize(55);
        assertThat(totalCandidates).isEqualTo(92);

        ExposedPathFetcher.CollectedSearches collected = ExposedPathFetcher.collect(ExposedPathFetcher.CATALOG, searches);
        ExposedPathFetchResult result =
                new ExposedPathFetchResult(SPA_BASELINE, collected.responses(), null);
        assertThat(ExposedPathDecisionLogic.decide(HOST, result)).isEmpty();
        assertThat(collected.inconclusiveRules()).isEmpty();
        assertThat(ExposedPathDecisionLogic.unevaluatedRules(result)).isEmpty();
    }

    private static int countRequests(Function<String, ProbeResponse> host, String baselineBody) {
        AtomicInteger requests = new AtomicInteger();
        for (ExposureProbeSpec spec : ExposedPathFetcher.CATALOG) {
            ExposedPathDecisionLogic.firstPositive(spec.ruleId(), spec.paths(), baselineBody, path -> {
                requests.incrementAndGet();
                return host.apply(path);
            });
        }
        return requests.get();
    }

    /** Single-path rules: one request, same outcome as before. */
    @Test
    void singlePathRule_oneRequestEitherWay() {
        List<String> requested = new ArrayList<>();
        ExposedPathDecisionLogic.CandidateSearch miss =
                search("EXPOSURE_GIT_CONFIG", "not found", requested, path -> at(path, 404, "text/plain", "not found"));
        assertThat(miss.positive()).isFalse();
        assertThat(miss.response().status()).isEqualTo(404);
        assertThat(requested).containsExactly("/.git/config");

        ExposedPathDecisionLogic.CandidateSearch hit = search("EXPOSURE_GIT_CONFIG", "not found", new ArrayList<>(),
                path -> at(path, 200, "text/plain", "[core]\nrepositoryformatversion = 0\n"));
        assertThat(hit.positive()).isTrue();
        assertThat(hit.requests()).isEqualTo(1);
    }

    /** The heapdump probe never downloads a body; its content-type signature must still select it. */
    @Test
    void heapdump_selectedOnContentTypeWithoutABody() {
        ExposedPathDecisionLogic.CandidateSearch heap = search("EXPOSURE_ACTUATOR_HEAPDUMP", "", new ArrayList<>(),
                path -> at(path, 200, "application/octet-stream", ""));
        assertThat(heap.positive()).isTrue();
    }

    @Test
    void transportFailureOnACandidate_isCountedSeparatelyFromNotFound() {
        ExposedPathDecisionLogic.CandidateSearch search = search("EXPOSURE_ENV_FILE", "not found", new ArrayList<>(),
                path -> path.equals("/.env") ? ProbeResponse.unreachable() : at(path, 404, "text/plain", "not found"));

        assertThat(search.positive()).isFalse();
        assertThat(search.transportFailures()).isEqualTo(1);
        assertThat(search.response().status()).isEqualTo(404);
    }

    /**
     * A default-port candidate with no response on a host whose baseline answered is a timeout or
     * reset, so the rule is inconclusive; an alt-port connection failure is the ordinary "port
     * closed" negative; a probe that never finished is inconclusive either way; and a rule that
     * matched is never inconclusive, whatever else failed along the way.
     */
    @Test
    void collect_marksOnlyDefaultPortFailuresAndUnfinishedProbesInconclusive() {
        ProbeResponse notFound = at("/x", 404, "text/plain", "not found");
        Map<String, ExposedPathDecisionLogic.CandidateSearch> finished = new HashMap<>();
        for (ExposureProbeSpec spec : ExposedPathFetcher.CATALOG) {
            finished.put(spec.ruleId(), new ExposedPathDecisionLogic.CandidateSearch(notFound, false, 0, 1));
        }
        finished.put("EXPOSURE_ENV_FILE", new ExposedPathDecisionLogic.CandidateSearch(notFound, false, 1, 5));
        finished.put("EXPOSURE_SQL_DUMP_FILE", new ExposedPathDecisionLogic.CandidateSearch(notFound, true, 2, 3));
        finished.put("EXPOSURE_DOCKER_API",
                new ExposedPathDecisionLogic.CandidateSearch(ProbeResponse.unreachable(), false, 1, 1));
        finished.remove("EXPOSURE_GIT_CONFIG");

        ExposedPathFetcher.CollectedSearches collected = ExposedPathFetcher.collect(ExposedPathFetcher.CATALOG, finished);

        assertThat(collected.inconclusiveRules()).containsExactlyInAnyOrder("EXPOSURE_ENV_FILE", "EXPOSURE_GIT_CONFIG");
        assertThat(collected.responses()).doesNotContainKey("EXPOSURE_GIT_CONFIG");
    }

    @Test
    void inconclusiveRules_reportedUnevaluatedWithTheRulesDerivedFromThem() {
        ExposedPathFetchResult result = new ExposedPathFetchResult(
                new ProbeResponse(404, "text/plain", 9L, "not found", "https://" + HOST + "/__nope__"),
                Map.of(), null, Map.of(), Map.of(), ProbeResponse.unreachable(), null, null, Map.of(),
                Set.of("EXPOSURE_ENV_FILE", "EXPOSURE_ACTUATOR_HEALTH"));

        assertThat(ExposedPathDecisionLogic.unevaluatedRules(result)).containsExactlyInAnyOrder(
                "EXPOSURE_ENV_FILE",
                "EXPOSURE_LIVE_SECRET_DETECTED",
                "EXPOSURE_ACTUATOR_HEALTH",
                "EXPOSURE_ACTUATOR_HEALTH_DETAILS");
    }

    /**
     * Probes never follow redirects. A host whose nonexistent-path baseline is sent to another
     * origin (apex to www) answered every candidate with the same redirect, so nothing on it was
     * looked at: its default-port rules are unevaluated, not clean. Alt-port services are separate
     * and stay evaluated.
     */
    @Test
    void baselineRedirectedOffHost_defaultPortRulesUnevaluated() {
        ProbeResponse redirect = new ProbeResponse(301, "text/html", 0L, "", "https://" + HOST + "/__nope__",
                "https://www." + HOST + "/__nope__");
        Set<String> unevaluated = ExposedPathDecisionLogic.unevaluatedRules(
                new ExposedPathFetchResult(redirect, Map.of(), null));

        Set<String> defaultPortRules = ExposedPathFetcher.CATALOG.stream()
                .filter(s -> s.altPort() == null)
                .map(ExposureProbeSpec::ruleId)
                .collect(Collectors.toSet());
        assertThat(unevaluated).containsAll(defaultPortRules);
        assertThat(unevaluated).contains(
                "EXPOSURE_LARAVEL_DEBUG_MODE",
                "EXPOSURE_JS_SOURCE_MAP",
                "EXPOSURE_ACTUATOR_INDEX",
                "EXPOSURE_ACTUATOR_HEALTH_DETAILS",
                "EXPOSURE_SECURITY_TXT_EXPIRED",
                "EXPOSURE_LIVE_SECRET_DETECTED");
        assertThat(unevaluated).doesNotContain("EXPOSURE_DOCKER_API", "EXPOSURE_KUBERNETES_API_UNAUTH");
    }

    /** The plain-HTTP fallback being sent back to the HTTPS side it could not open is the same: nothing was looked at. */
    @Test
    void baselineOnHttpFallbackRedirectedToHttps_unevaluated() {
        ProbeResponse redirect = new ProbeResponse(301, "text/html", 0L, "", "http://" + HOST + "/__nope__",
                "https://" + HOST + "/__nope__");
        assertThat(ExposedPathDecisionLogic.unevaluatedRules(new ExposedPathFetchResult(redirect, Map.of(), null)))
                .contains("EXPOSURE_ENV_FILE");
    }

    /** Everything going to the site's own /login is the host answering for itself - evaluated. */
    @Test
    void baselineRedirectedWithinTheSameOrigin_evaluated() {
        ProbeResponse relative = new ProbeResponse(302, "text/html", 0L, "", "https://" + HOST + "/__nope__", "/login");
        ProbeResponse absolute = new ProbeResponse(302, "text/html", 0L, "", "https://" + HOST + "/__nope__",
                "https://" + HOST.toUpperCase() + ":443/login");
        assertThat(ExposedPathDecisionLogic.unevaluatedRules(new ExposedPathFetchResult(relative, Map.of(), null)))
                .isEmpty();
        assertThat(ExposedPathDecisionLogic.unevaluatedRules(new ExposedPathFetchResult(absolute, Map.of(), null)))
                .isEmpty();
    }
}
