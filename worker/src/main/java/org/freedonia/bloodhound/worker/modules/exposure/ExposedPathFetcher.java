package org.freedonia.bloodhound.worker.modules.exposure;

import org.freedonia.bloodhound.worker.modules.common.LinearTagScan;
import org.freedonia.bloodhound.common.net.SafeHttpGet;
import java.io.IOException;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import org.freedonia.bloodhound.common.net.OneShotHttpClient;
import org.freedonia.bloodhound.common.net.SafeAddressValidator;
import org.freedonia.bloodhound.common.net.ScanUserAgent;
import org.freedonia.bloodhound.worker.ratelimit.HostnameRateLimiter;

/**
 * Fetch side of the exposure-checks module: ~20 independent, plain
 * HTTP GET/POST probes (equivalent to browser requests, genuinely passive
 * per the Tier 1 boundary) plus one raw-socket Redis INFO probe, run with
 * bounded concurrency. No interpretation here - see
 * {@link ExposedPathDecisionLogic}.
 */
public class ExposedPathFetcher {

    /** Bounds how much of a response body we ever hold in memory - enough to find a JSON marker near the start, never a full multi-MB dump. */
    static final int BODY_LIMIT_BYTES = 65_536;

    private static final int PARALLELISM = 8;
    private static final int DEFAULT_PORT_CONNECT_TIMEOUT_S = 5;
    private static final int ALT_PORT_CONNECT_TIMEOUT_S = 3;
    private static final int REQUEST_TIMEOUT_S = 6;

    /**
     * Connect + headers + body for one HTTP probe - see SafeHttpGet#send. REQUEST_TIMEOUT_S on
     * the request only bounds the wait for headers; reading up to BODY_LIMIT_BYTES of body (or
     * discarding all of it, for skipBody probes) had no time limit at all. Most probes run on
     * the catalog pool, where fetch()'s 30-second Future.get at least stopped waiting for a
     * stalled one - but the baseline probe, the homepage fetch behind the script-URL checks and
     * the RabbitMQ probe run directly on the job thread, where a body that never ended held the
     * whole EXPOSURE_CHECKS job (and, before the per-job deadline existed, the worker).
     */
    private static final Duration PROBE_TOTAL_DEADLINE = Duration.ofSeconds(15);

    /**
     * Accept-all, scoped to this file's one altPortHttps=true probe (Kubernetes), where "can we
     * read the body at all" is the only question, not chain trust. Deliberately an
     * X509ExtendedTrustManager, not the plain 3-method X509TrustManager TlsFetcher's own
     * PERMISSIVE_TRUST_MANAGER uses: TlsFetcher talks to a raw SSLSocket directly, but
     * java.net.http.HttpClient wraps a plain X509TrustManager in its own
     * AbstractTrustManagerWrapper, which performs a MANDATORY hostname/identity check
     * unconditionally - confirmed live before writing this (a self-signed, IP-only cert was
     * rejected with "No subject alternative names present" even with a fully-permissive plain
     * X509TrustManager AND SSLParameters.setEndpointIdentificationAlgorithm(null) on the client).
     * Only the extended interface's socket/engine overloads bypass that wrapper entirely.
     */
    private static final X509ExtendedTrustManager PERMISSIVE_TRUST_MANAGER = new X509ExtendedTrustManager() {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {}

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {}

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    };

    /** Every check except Redis (handled separately - it isn't HTTP). Bounded, deliberately not expanded beyond this list for Phase 1. */
    static final List<ExposureProbeSpec> CATALOG = List.of(
            ExposureProbeSpec.getNoBody("EXPOSURE_ACTUATOR_HEAPDUMP", List.of("/actuator/heapdump")),
            ExposureProbeSpec.get("EXPOSURE_ACTUATOR_ENV", List.of("/actuator/env")),
            ExposureProbeSpec.get("EXPOSURE_ACTUATOR_BEANS", List.of("/actuator/beans")),
            ExposureProbeSpec.get("EXPOSURE_ACTUATOR_MAPPINGS", List.of("/actuator/mappings")),
            ExposureProbeSpec.get("EXPOSURE_ACTUATOR_CONFIGPROPS", List.of("/actuator/configprops")),
            ExposureProbeSpec.get("EXPOSURE_ACTUATOR_THREADDUMP", List.of("/actuator/threaddump")),
            ExposureProbeSpec.get("EXPOSURE_ACTUATOR_LOGGERS", List.of("/actuator/loggers")),
            ExposureProbeSpec.get("EXPOSURE_ACTUATOR_HEALTH", List.of("/actuator/health")),
            ExposureProbeSpec.get("EXPOSURE_ACTUATOR_INFO", List.of("/actuator/info")),
            ExposureProbeSpec.get("EXPOSURE_ACTUATOR_INDEX", List.of("/actuator")),
            ExposureProbeSpec.get("EXPOSURE_GIT_CONFIG", List.of("/.git/config")),
            // Subversion's own equivalent of the Git check above - a standard pairing in most
            // scanners (Nikto checks both). Pre-1.7 SVN working copies keep a plain-text entries
            // file per directory disclosing the full repository URL and revision metadata;
            // 1.7+ instead uses a SQLite database (.svn/wc.db) this check doesn't attempt to
            // fingerprint, so this only catches older working copies - still a real, if shrinking,
            // population given how long unmaintained legacy deployments stay online.
            ExposureProbeSpec.get("EXPOSURE_SVN_ENTRIES", List.of("/.svn/entries")),
            // Beyond the bare ".env" this already covered, modern framework tooling (Next.js,
            // Create React App, Vite, Django) commonly layers environment-specific files on top -
            // each one just as likely to be accidentally included in a deployed build artifact.
            ExposureProbeSpec.get(
                    "EXPOSURE_ENV_FILE",
                    List.of(
                            "/.env", "/.env.local", "/.env.production", "/.env.development",
                            "/.env.production.local")),
            ExposureProbeSpec.get("EXPOSURE_AWS_CREDENTIALS", List.of("/.aws/credentials")),
            ExposureProbeSpec.get("EXPOSURE_SWAGGER_UI", List.of("/v2/api-docs", "/v3/api-docs")),
            ExposureProbeSpec.post("EXPOSURE_GRAPHQL_INTROSPECTION", "/graphql", "{\"query\":\"{__schema{types{name}}}\"}"),
            ExposureProbeSpec.get("EXPOSURE_PHPMYADMIN", List.of("/phpmyadmin/", "/phpMyAdmin/")),
            ExposureProbeSpec.get("EXPOSURE_JENKINS_SCRIPT", List.of("/script")),
            ExposureProbeSpec.get("EXPOSURE_KIBANA_UNAUTH", List.of("/app/kibana")),
            ExposureProbeSpec.get("EXPOSURE_SECURITY_TXT_PRESENT", List.of("/.well-known/security.txt")),
            ExposureProbeSpec.get("EXPOSURE_DS_STORE", List.of("/.DS_Store")),
            ExposureProbeSpec.get(
                    "EXPOSURE_DIRECTORY_LISTING",
                    List.of("/backup/", "/backups/", "/uploads/", "/files/", "/old/", "/tmp/", "/logs/", "/assets/", "/images/")),
            ExposureProbeSpec.get(
                    "EXPOSURE_BACKUP_ARCHIVE",
                    List.of("/backup.zip", "/www.zip", "/site.zip", "/backup.tar.gz", "/www.tar.gz")),
            ExposureProbeSpec.get(
                    "EXPOSURE_SQL_DUMP_FILE",
                    List.of("/backup.sql", "/db.sql", "/database.sql", "/dump.sql", "/site.sql")),
            ExposureProbeSpec.get("EXPOSURE_PHP_INFO", List.of("/phpinfo.php", "/info.php", "/php_info.php", "/test.php")),
            ExposureProbeSpec.get("EXPOSURE_SSH_PRIVATE_KEY", List.of("/id_rsa", "/.ssh/id_rsa", "/id_dsa", "/server.key", "/private.key")),
            ExposureProbeSpec.get("EXPOSURE_PROMETHEUS_METRICS", List.of("/metrics")),
            ExposureProbeSpec.get("EXPOSURE_SPRING_BOOT_H2_CONSOLE", List.of("/h2-console", "/h2-console/login.jsp")),
            ExposureProbeSpec.get("EXPOSURE_LARAVEL_TELESCOPE", List.of("/telescope", "/telescope/requests")),
            ExposureProbeSpec.get("EXPOSURE_ASPNET_TRACE_AXD", List.of("/trace.axd")),
            ExposureProbeSpec.get("EXPOSURE_ASPNET_ELMAH", List.of("/elmah.axd")),
            // web.config (classic .NET, XML) and appsettings.json (.NET Core, JSON) are the
            // ecosystem's own equivalent of EXPOSURE_ENV_FILE - both routinely hold connection
            // strings and API keys. Properly-configured IIS blocks web.config from being served
            // as static content via a built-in handler mapping, but a misconfigured reverse
            // proxy/container setup serving a .NET app's whole publish directory as static files
            // has neither that protection nor PHP/Node's convention of treating a leading dot as
            // special.
            ExposureProbeSpec.get("EXPOSURE_DOTNET_CONFIG_FILE", List.of("/web.config", "/appsettings.json")),
            ExposureProbeSpec.get("EXPOSURE_ADMINER", List.of("/adminer.php", "/adminer/index.php", "/adminer/")),
            // WordPress's xmlrpc.php, enabled by default, is a classic hardening item every WP
            // security scanner flags: its system.multicall method lets an attacker attempt
            // thousands of login guesses in a single HTTP request (bypassing simple per-request
            // rate limiting), and pingback.ping can be abused as a server-side request forgery
            // vector to make the site itself probe arbitrary internal/external URLs.
            ExposureProbeSpec.get("EXPOSURE_WORDPRESS_XMLRPC", List.of("/xmlrpc.php")),
            // Distinct from xmlrpc.php above: that's about the RATE a brute-force attacker can
            // guess at, this is about WHICH usernames to guess. WordPress's REST API users
            // endpoint is enabled by default and, unless a hardening plugin/config restricts it,
            // lists every registered account's slug (often the real login username) and display
            // name to anyone, unauthenticated - a classic WPScan/Wordfence-flagged info
            // disclosure that directly feeds credential-stuffing and brute-force attacks.
            ExposureProbeSpec.get("EXPOSURE_WORDPRESS_USER_ENUMERATION", List.of("/wp-json/wp/v2/users")),
            ExposureProbeSpec.altPort("EXPOSURE_DOCKER_API", "/version", 2375),
            // 2376 is Docker's TLS-secured daemon port - a real, documented misconfiguration
            // (--tls set without --tlsverify, or a server cert issued with no client-CA check)
            // leaves the full API reachable to anyone who can complete a TLS handshake at all,
            // invisible to the 2375 (plain HTTP) check above.
            ExposureProbeSpec.altPortHttps("EXPOSURE_DOCKER_API_TLS", "/version", 2376),
            ExposureProbeSpec.altPort("EXPOSURE_ELASTICSEARCH_UNAUTH", "/", 9200),
            ExposureProbeSpec.altPort("EXPOSURE_CONSUL_UNAUTH", "/v1/status/leader", 8500),
            // Distinct from EXPOSURE_PROMETHEUS_METRICS (an individual application's own scraped
            // /metrics endpoint): this is the Prometheus SERVER itself, on its own default port
            // (9090), with its query API left open. Unauthenticated access here discloses the
            // full scrape configuration - every monitored service/job name across the whole
            // fleet, a far broader reconnaissance surface than one app's own counters.
            ExposureProbeSpec.altPort("EXPOSURE_PROMETHEUS_SERVER_UNAUTH", "/api/v1/status/config", 9090),
            // Apache Solr has no built-in authentication enabled by default - its admin API is
            // reachable on its default port (8983) with no credentials whatsoever unless an
            // operator explicitly layers on Basic Auth/Kerberos or a reverse proxy. Solr's own
            // history includes multiple RCE-class CVEs reachable once any admin API access is
            // available (e.g. CVE-2017-12629 XXE+RCE via the Config API, CVE-2019-0193 RCE via
            // the DataImportHandler), making bare unauthenticated admin access itself the
            // meaningful finding, independent of any one specific CVE.
            ExposureProbeSpec.altPort("EXPOSURE_SOLR_ADMIN_UNAUTH", "/solr/admin/info/system", 8983),
            // CouchDB's historical "admin party" mode (no admin user configured at all - the
            // pre-2.0 default, still reachable on any instance that skipped the setup wizard):
            // anyone can read (and in true admin-party mode, write) any database with no
            // authentication whatsoever. /_all_dbs lists every database on the server - itself a
            // meaningful disclosure even short of confirming write access.
            ExposureProbeSpec.altPort("EXPOSURE_COUCHDB_ADMIN_PARTY", "/_all_dbs", 5984),
            // Jupyter's REST API requires its token/password for every endpoint by default -
            // except on an install explicitly started with --NotebookApp.token='' and
            // --NotebookApp.password='' ("just let me use it locally" convenience that's
            // sometimes left in place on a publicly reachable host). A real unauthenticated
            // instance answers /api/status with plain JSON; a protected one answers 403.
            ExposureProbeSpec.altPort("EXPOSURE_JUPYTER_UNAUTH", "/api/status", 8888),
            // pgAdmin's own conventional Docker-Compose port mapping (not a single true fixed
            // default the way Redis's 6379 is - pgAdmin's upstream container listens on 80
            // internally, and 5050 is simply the overwhelmingly common external mapping used by
            // pgAdmin's own official Docker quick-start and virtually every tutorial copying it).
            // Same "exposed admin login surface" finding shape as EXPOSURE_PHPMYADMIN/
            // EXPOSURE_ADMINER - flagged on the login console's own presence, not a confirmed
            // auth bypass.
            ExposureProbeSpec.altPort("EXPOSURE_PGADMIN", "/", 5050),
            // Airflow's REST API lists every DAG - including each one's own Python source - when
            // either the webserver's authentication is disabled (a real, documented Airflow 1.x
            // default that some operators never changed after upgrading) or an anonymous/public
            // role has been granted read access. Custom DAG code often embeds credentials or
            // business logic, and depending on RBAC configuration the same unauthenticated access
            // can extend to triggering DAG runs - arbitrary code execution on the Airflow host.
            ExposureProbeSpec.altPort("EXPOSURE_AIRFLOW_UNAUTH", "/api/v1/dags", 8080),
            // MLflow has no built-in authentication mechanism at all, the same situation as
            // Prometheus - reachability of its own tracking-server API is itself the finding,
            // not a bypass of anything. Discloses every experiment, run, metric, parameter, and
            // model artifact path tracked on the server.
            ExposureProbeSpec.altPort("EXPOSURE_MLFLOW_UNAUTH", "/api/2.0/mlflow/experiments/list", 5000),
            // etcd's v3 gRPC-gateway KV API on its default client port (2379). etcd backs
            // Kubernetes' entire cluster state - including Secrets, which (absent an explicit
            // encryption-at-rest configuration) are stored base64-encoded, i.e. plaintext-
            // equivalent - so an unauthenticated, queryable etcd is close to full cluster
            // compromise, not just a data-disclosure finding. The request body is a RangeRequest
            // for key=range_end=0x00 (base64 "AA=="), etcd's own documented convention for "every
            // key in the store."
            ExposureProbeSpec.altPortPost(
                    "EXPOSURE_ETCD_UNAUTH", "/v3/kv/range", 2379, "{\"key\":\"AA==\",\"range_end\":\"AA==\"}"),
            ExposureProbeSpec.altPort("EXPOSURE_GRAFANA_UNAUTH", "/api/health", 3000),
            ExposureProbeSpec.altPort("EXPOSURE_MONGO_EXPRESS_UNAUTH", "/", 8081),
            ExposureProbeSpec.altPort("EXPOSURE_TRAEFIK_DASHBOARD_UNAUTH", "/api/rawdata", 8080),
            // Deliberately a separate rule_id from the plain-host EXPOSURE_JENKINS_SCRIPT probe
            // above, not a merge - reusing that rule_id here would collide as a Map key in the
            // same fetch (two concurrently-run probes would silently overwrite one another in
            // ExposedPathFetcher's single responses map). This checks a genuinely different
            // attack surface: Jenkins's own dedicated default port (8080), separate from whatever
            // the site's main HTTP(S) port the plain-host probe already reaches - the same
            // same-service-different-port split already used for EXPOSURE_DOCKER_API/
            // EXPOSURE_DOCKER_API_TLS.
            ExposureProbeSpec.altPort("EXPOSURE_JENKINS_SCRIPT_CONSOLE_UNAUTH", "/script", 8080),
            ExposureProbeSpec.altPortHttps("EXPOSURE_KUBERNETES_API_UNAUTH", "/api/v1/namespaces", 6443),
            // `kubectl proxy`'s own default port and purpose: an unauthenticated plain-HTTP proxy
            // straight to the cluster API, normally bound to localhost for local development
            // convenience - but Kubernetes' own hardening docs specifically warn against running
            // it with --address=0.0.0.0 on a reachable host, and real-world incidents (the 2018
            // Tesla cryptojacking breach among them) trace back to exactly this misconfiguration.
            // Distinct from EXPOSURE_KUBERNETES_API_UNAUTH above (that's the apiserver's own TLS
            // port, 6443) - this is a separate, plain-HTTP exposure vector with its own default
            // port, the same same-service-different-port split already used for
            // EXPOSURE_DOCKER_API/EXPOSURE_DOCKER_API_TLS.
            ExposureProbeSpec.altPort("EXPOSURE_KUBECTL_PROXY_UNAUTH", "/api/v1/namespaces", 8001),
            ExposureProbeSpec.get("EXPOSURE_APACHE_SERVER_STATUS", List.of("/server-status", "/server-status/")),
            ExposureProbeSpec.get("EXPOSURE_NGINX_STUB_STATUS", List.of("/nginx_status", "/status", "/basic_status")));

    public ExposedPathFetchResult fetch(String hostname) {
        ProbeResponse baseline =
                probe(hostname, "/__bloodhound_probe_nonexistent_" + UUID.randomUUID() + "__", "GET", null, null, false);

        String baselineBody = baseline.body();
        Map<String, ExposedPathDecisionLogic.CandidateSearch> searches = new ConcurrentHashMap<>();
        ExecutorService pool = Executors.newFixedThreadPool(PARALLELISM);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (ExposureProbeSpec spec : CATALOG) {
                futures.add(pool.submit(() -> searches.put(spec.ruleId(), searchCandidates(hostname, spec, baselineBody))));
            }
            for (Future<?> f : futures) {
                try {
                    f.get(30, TimeUnit.SECONDS);
                } catch (Exception ignored) {
                    // leaves that probe's entry absent - reported as inconclusive below, not as "no finding"
                }
            }
        } finally {
            pool.shutdownNow();
        }
        // Snapshot before reading: a task interrupted by shutdownNow() can still finish and write
        // after this point, and must not change a result decision logic is already reading.
        CollectedSearches collected = collect(CATALOG, Map.copyOf(searches));

        String redisResponse = probeRedis(hostname);
        ScriptProbeResults scriptProbes = fetchScriptRelatedCandidates(hostname);
        Map<Integer, String> jdwpResponses = probeJdwp(hostname);
        ProbeResponse rabbitMqResponse = probeRabbitMq(hostname);
        String vncResponse = probeVnc(hostname);
        String snmpResponse = probeSnmp(hostname);
        return new ExposedPathFetchResult(
                baseline, collected.responses(), redisResponse, scriptProbes.sourceMapResponses(), jdwpResponses,
                rabbitMqResponse, vncResponse, snmpResponse, scriptProbes.scriptBodyResponses(),
                collected.inconclusiveRules());
    }

    /** The per-rule responses and the rules that could not be judged - see {@link #collect}. */
    record CollectedSearches(Map<String, ProbeResponse> responses, Set<String> inconclusiveRules) {}

    /**
     * Folds the finished candidate searches into the fetch result. A spec with no finished search
     * (its task timed out or threw) is inconclusive rather than silently "no finding", and so is a
     * default-port rule that matched nothing while a candidate got no response at all: the
     * baseline just proved this host answers HTTP(S) on that port, so a candidate with no answer
     * is a timeout/reset, not "nothing there". On an alt port a refused or filtered connection is
     * the normal "service not exposed" answer and stays an ordinary negative.
     */
    static CollectedSearches collect(
            List<ExposureProbeSpec> catalog, Map<String, ExposedPathDecisionLogic.CandidateSearch> finished) {
        Map<String, ProbeResponse> responses = new HashMap<>();
        Set<String> inconclusiveRules = new TreeSet<>();
        for (ExposureProbeSpec spec : catalog) {
            ExposedPathDecisionLogic.CandidateSearch search = finished.get(spec.ruleId());
            if (search == null) {
                inconclusiveRules.add(spec.ruleId());
                continue;
            }
            responses.put(spec.ruleId(), search.response());
            if (!search.positive() && search.transportFailures() > 0 && spec.altPort() == null) {
                inconclusiveRules.add(spec.ruleId());
            }
        }
        return new CollectedSearches(Map.copyOf(responses), Set.copyOf(inconclusiveRules));
    }

    /** Same-host {@code <script src>} URLs referenced by the homepage, capped and bounded - the input to EXPOSURE_JS_SOURCE_MAP. */
    private static final Pattern SCRIPT_SRC_PATTERN = Pattern.compile("(?i)<script\\b[^>]*\\bsrc\\s*=\\s*[\"']([^\"']+)[\"']");

    /** The prefix of {@link #SCRIPT_SRC_PATTERN} that marks where a candidate tag starts - see {@link LinearTagScan}, which is how the pattern is applied (a plain find() loop over it is quadratic on a crafted page). */
    private static final Pattern SCRIPT_TAG_OPEN = Pattern.compile("(?i)<script\\b");
    private static final int MAX_SOURCE_MAP_PROBES = 6;

    /** The two script-URL-keyed probe maps that share one homepage fetch + script-URL extraction - see {@link #fetchScriptRelatedCandidates}. */
    private record ScriptProbeResults(
            Map<String, ProbeResponse> sourceMapResponses, Map<String, ProbeResponse> scriptBodyResponses) {}

    /**
     * Unlike every other check in this class, a source map isn't reachable at a fixed, guessable
     * path - modern bundlers (Next.js, webpack, Vite) emit a content-hashed filename per build, so
     * the only way to find one is to fetch the homepage, read which JS files it actually
     * references, and check whether each one's own ".map" counterpart is also publicly served.
     * Same-host only (never follows a script src to a different origin - that's a CDN/third-party
     * script, not this target's own build output, and fetching it would be exactly the kind of
     * SSRF-adjacent "connect wherever a response on this page happens to point" this codebase's
     * same-host discipline exists to avoid), and bounded to MAX_SOURCE_MAP_PROBES distinct scripts
     * so a page with dozens of chunks doesn't balloon this module's request count.
     *
     * <p>Also fetches each script's own body (not just its ".map" sibling) in the same pass - the
     * input to the JS-bundle secret scan (see ExposedPathDecisionLogic) - reusing the one homepage
     * fetch and script-URL extraction rather than repeating both just to get a second probe type.
     */
    private ScriptProbeResults fetchScriptRelatedCandidates(String hostname) {
        ProbeResponse homepage = probe(hostname, "/", "GET", null, null, false);
        if (homepage.body() == null || homepage.url() == null) {
            return new ScriptProbeResults(Map.of(), Map.of());
        }
        Set<String> scriptUrls = extractSameHostScriptUrls(hostname, homepage.url(), homepage.body());
        if (scriptUrls.isEmpty()) {
            return new ScriptProbeResults(Map.of(), Map.of());
        }
        Map<String, ProbeResponse> mapResults = new ConcurrentHashMap<>();
        Map<String, ProbeResponse> bodyResults = new ConcurrentHashMap<>();
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(4, scriptUrls.size()));
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (String scriptUrl : scriptUrls) {
                futures.add(pool.submit(() -> mapResults.put(scriptUrl, probeAbsoluteUrl(scriptUrl + ".map"))));
                futures.add(pool.submit(() -> bodyResults.put(scriptUrl, probeAbsoluteUrl(scriptUrl))));
            }
            for (Future<?> f : futures) {
                try {
                    f.get(15, TimeUnit.SECONDS);
                } catch (Exception ignored) {
                    // leaves that script's entry absent; decision logic treats a missing entry as "no finding"
                }
            }
        } finally {
            pool.shutdownNow();
        }
        return new ScriptProbeResults(mapResults, bodyResults);
    }

    private static Set<String> extractSameHostScriptUrls(String hostname, String homepageUrl, String body) {
        URI base = URI.create(homepageUrl);
        Set<String> result = new LinkedHashSet<>();
        LinearTagScan.forEachMatch(SCRIPT_TAG_OPEN, SCRIPT_SRC_PATTERN, body, m -> {
            String src = m.group(1);
            if (!src.startsWith("data:")) {
                try {
                    URI resolved = base.resolve(src);
                    if (hostname.equalsIgnoreCase(resolved.getHost())
                            && resolved.getPath() != null
                            && resolved.getPath().endsWith(".js")) {
                        result.add(resolved.toString());
                    }
                } catch (Exception ignored) {
                    // an unparseable src attribute just isn't probed - not fatal to the rest of the page
                }
            }
            return result.size() < MAX_SOURCE_MAP_PROBES;
        });
        return result;
    }

    private ProbeResponse probeAbsoluteUrl(String url) {
        URI uri = URI.create(url);
        HostnameRateLimiter.shared().acquire(uri.getHost());
        try {
            return doProbe(uri, "GET", null, false, false);
        } catch (Exception e) {
            return ProbeResponse.unreachable();
        }
    }

    /**
     * Walks the spec's candidate paths until one matches the rule's own signature - see
     * {@link ExposedPathDecisionLogic#firstPositive} for why a plain 200 is not enough to stop.
     * Each request still goes through probe()'s rate limiter, so trying more candidates on a
     * catch-all host spreads out in time rather than bursting.
     */
    private ExposedPathDecisionLogic.CandidateSearch searchCandidates(
            String hostname, ExposureProbeSpec spec, String baselineBody) {
        return ExposedPathDecisionLogic.firstPositive(
                spec.ruleId(),
                spec.paths(),
                baselineBody,
                path -> probe(
                        hostname, path, spec.method(), spec.postBody(), spec.altPort(), spec.altPortHttps(),
                        spec.skipBody()));
    }

    private ProbeResponse probe(
            String hostname, String path, String method, String postBody, Integer altPort, boolean skipBody) {
        return probe(hostname, path, method, postBody, altPort, false, skipBody);
    }

    private ProbeResponse probe(
            String hostname,
            String path,
            String method,
            String postBody,
            Integer altPort,
            boolean altPortHttps,
            boolean skipBody) {
        HostnameRateLimiter.shared().acquire(hostname);
        boolean isAltPort = altPort != null;
        String scheme = isAltPort && altPortHttps ? "https" : isAltPort ? "http" : "https";
        URI uri = isAltPort ? URI.create(scheme + "://" + hostname + ":" + altPort + path) : URI.create("https://" + hostname + path);
        try {
            return doProbe(uri, method, postBody, skipBody, isAltPort);
        } catch (Exception httpsFailure) {
            if (isAltPort) {
                return ProbeResponse.unreachable();
            }
            // Default-port probes fall back to plain HTTP only on a connection-level failure, matching
            // HttpHeaderFetcher's existing HTTPS-first-then-HTTP pattern for reaching a target at all.
            try {
                return doProbe(URI.create("http://" + hostname + path), method, postBody, skipBody, false);
            } catch (Exception httpFailure) {
                return ProbeResponse.unreachable();
            }
        }
    }

    private ProbeResponse doProbe(URI uri, String method, String postBody, boolean skipBody, boolean isAltPort)
            throws IOException, InterruptedException {
        // Unlike every other target-facing fetcher in this module (HttpHeaderFetcher/TechFetcher/
        // DocumentFetcher via SafeHttpGet, NucleiFetcher/CloudBucketChecker directly), this class makes
        // ~21 independent connections per host by hostname string rather than a pre-resolved address, so
        // each one re-checks here rather than relying on a single check somewhere further up the call
        // chain - a target whose DNS flips mid-scan (TTL=0 rebinding) would otherwise sail every one of
        // these connections straight past the SSRF guard after just one earlier check. Matches the same
        // single check-then-connect pattern the rest of the codebase already accepts as its baseline (see
        // SafeHttpGet's javadoc for the residual TOCTOU gap that pattern doesn't fully close).
        SafeAddressValidator.requireSafeIfResolvable(uri.getHost());
        HttpClient.Builder clientBuilder = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(isAltPort ? ALT_PORT_CONNECT_TIMEOUT_S : DEFAULT_PORT_CONNECT_TIMEOUT_S));
        // The Kubernetes API server (the one altPortHttps=true entry in this catalog) almost never
        // has its cluster CA in any public trust store - a real cluster's own operator-generated CA
        // is self-signed by design. Unlike the default-port path above (where a non-trusting
        // handshake failure is one of two real signals this module cares about - see
        // HttpHeaderFetcher's own equivalent reasoning), this is purely "can we read the response
        // body at all," so a permissive trust manager here doesn't throw away any signal.
        if (isAltPort && "https".equals(uri.getScheme())) {
            try {
                SSLContext ctx = SSLContext.getInstance("TLS");
                ctx.init(null, new TrustManager[] {PERMISSIVE_TRUST_MANAGER}, new SecureRandom());
                clientBuilder.sslContext(ctx);
            } catch (java.security.GeneralSecurityException e) {
                throw new IllegalStateException("TLS unavailable in this JVM", e);
            }
        }
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(REQUEST_TIMEOUT_S))
                .header("User-Agent", ScanUserAgent.VALUE);
        if ("POST".equals(method)) {
            builder.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(postBody));
        } else {
            builder.GET();
        }
        return OneShotHttpClient.call(clientBuilder, client -> exchange(client, builder.build(), skipBody));
    }

    private static ProbeResponse exchange(HttpClient client, HttpRequest request, boolean skipBody)
            throws IOException, InterruptedException {
        String url = request.uri().toString();
        if (skipBody) {
            HttpResponse<Void> response = SafeHttpGet.send(
                    client, request, HttpResponse.BodyHandlers.discarding(), PROBE_TOTAL_DEADLINE);
            return new ProbeResponse(
                    response.statusCode(),
                    response.headers().firstValue("content-type").orElse(null),
                    contentLength(response),
                    "",
                    url,
                    response.headers().firstValue("location").orElse(null));
        }

        HttpResponse<InputStream> response = SafeHttpGet.send(
                client, request, HttpResponse.BodyHandlers.ofInputStream(), PROBE_TOTAL_DEADLINE);
        byte[] buf = new byte[BODY_LIMIT_BYTES];
        int read;
        try (InputStream is = response.body()) {
            read = is.readNBytes(buf, 0, buf.length);
        }
        String body = new String(buf, 0, read, StandardCharsets.UTF_8);
        return new ProbeResponse(
                response.statusCode(), response.headers().firstValue("content-type").orElse(null), (long) read, body,
                url, response.headers().firstValue("location").orElse(null));
    }

    private static Long contentLength(HttpResponse<?> response) {
        OptionalLong cl = response.headers().firstValueAsLong("content-length");
        return cl.isPresent() ? cl.getAsLong() : null;
    }

    /**
     * Raw RESP-ish probe: a bare "INFO\r\n" is enough to get a real,
     * unauthenticated Redis server to reply with its bulk-string info blob;
     * an ACL/requirepass-protected server replies with a "-NOAUTH"/"-ERR"
     * line instead, which decision logic treats as a negative (properly
     * secured), not a finding.
     */
    private String probeRedis(String hostname) {
        HostnameRateLimiter.shared().acquire(hostname);
        try (Socket socket = new Socket()) {
            // Same SSRF re-check as doProbe() - this is a raw socket connect by hostname, not HTTP,
            // so it needs its own guard rather than sharing doProbe()'s. resolveSafeAddress, not
            // requireSafeIfResolvable + a hostname-based InetSocketAddress: connecting to the one
            // already-validated address (rather than letting the socket re-resolve the hostname
            // independently) closes the DNS-rebinding TOCTOU window a security review flagged here -
            // no SNI/hostname-verification concerns to preserve, unlike TlsFetcher, since this is a
            // plain TCP connection.
            java.net.InetAddress resolved = SafeAddressValidator.resolveSafeAddress(hostname);
            socket.connect(new InetSocketAddress(resolved, 6379), ALT_PORT_CONNECT_TIMEOUT_S * 1000);
            socket.setSoTimeout(REQUEST_TIMEOUT_S * 1000);
            socket.getOutputStream().write("INFO\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            byte[] buf = new byte[4096];
            int read = socket.getInputStream().read(buf);
            if (read <= 0) {
                return null;
            }
            return new String(buf, 0, read, StandardCharsets.ISO_8859_1);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * JDWP (Java Debug Wire Protocol) has no built-in authentication at all by design - the
     * protocol's own spec has no concept of a credential. A reachable JDWP listener (started with
     * e.g. {@code -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:8000} for remote
     * debugging convenience) lets anyone who can connect invoke arbitrary methods and inject
     * arbitrary bytecode into the running JVM - direct, unauthenticated remote code execution,
     * with a well-known public exploit module. Unlike Redis there's no single universal default
     * port, so both of JDWP's two conventional debug ports (5005 - IntelliJ/Eclipse's own
     * suggested default; 8000 - another extremely common convention) are probed. The protocol's
     * own handshake: the connecting side sends the literal ASCII string "JDWP-Handshake" (14
     * bytes, no terminator), and a real JDWP listener echoes back the exact same string.
     */
    private static final List<Integer> JDWP_CANDIDATE_PORTS = List.of(5005, 8000);

    private static final String JDWP_HANDSHAKE = "JDWP-Handshake";

    private Map<Integer, String> probeJdwp(String hostname) {
        Map<Integer, String> results = new java.util.LinkedHashMap<>();
        for (int port : JDWP_CANDIDATE_PORTS) {
            String response = probeJdwpPort(hostname, port);
            if (response != null) {
                results.put(port, response);
            }
        }
        return results;
    }

    /**
     * RabbitMQ's management plugin REST API on its default port (15672), probed with its own
     * extremely well-known default credential pair (guest:guest) - the same single
     * well-known-credential pattern FtpAnonymousChecker already established for anonymous FTP
     * login, not a brute-force attempt. Modern RabbitMQ (since 3.3.0) restricts the guest user to
     * localhost connections by default, but real-world deployments routinely re-enable remote
     * guest access or simply never changed the password. /api/whoami is deliberately used over
     * the heavier /api/overview - same auth requirement, smaller response.
     */
    private ProbeResponse probeRabbitMq(String hostname) {
        HostnameRateLimiter.shared().acquire(hostname);
        String credential = java.util.Base64.getEncoder().encodeToString("guest:guest".getBytes(StandardCharsets.UTF_8));
        URI uri = URI.create("http://" + hostname + ":15672/api/whoami");
        try {
            SafeAddressValidator.requireSafeIfResolvable(uri.getHost());
            HttpClient.Builder clientBuilder =
                    HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(ALT_PORT_CONNECT_TIMEOUT_S));
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(REQUEST_TIMEOUT_S))
                    .header("User-Agent", ScanUserAgent.VALUE)
                    .header("Authorization", "Basic " + credential)
                    .GET()
                    .build();
            // Capped, deadline-bound read. This was BodyHandlers.ofString() followed by a
            // substring: the whole response was buffered first - unbounded in memory, and (the
            // request timeout stopping at headers) unbounded in time - and only then truncated.
            // Anything listening on a scanned host's port 15672 chooses what it sends back.
            return OneShotHttpClient.call(clientBuilder, client -> {
                HttpResponse<InputStream> response = SafeHttpGet.send(
                        client, request, HttpResponse.BodyHandlers.ofInputStream(), PROBE_TOTAL_DEADLINE);
                String body = SafeHttpGet.readCappedUtf8(response.body(), BODY_LIMIT_BYTES);
                return new ProbeResponse(
                        response.statusCode(), response.headers().firstValue("content-type").orElse(null),
                        (long) body.length(), body, uri.toString());
            });
        } catch (Exception e) {
            return ProbeResponse.unreachable();
        }
    }

    private String probeJdwpPort(String hostname, int port) {
        HostnameRateLimiter.shared().acquire(hostname);
        try (Socket socket = new Socket()) {
            // Same reasoning as probeRedis's own equivalent comment: a raw socket connect by
            // hostname needs its own SSRF re-check, and connecting to the one already-validated
            // address (rather than letting the socket re-resolve the hostname independently)
            // closes the DNS-rebinding TOCTOU window.
            java.net.InetAddress resolved = SafeAddressValidator.resolveSafeAddress(hostname);
            socket.connect(new InetSocketAddress(resolved, port), ALT_PORT_CONNECT_TIMEOUT_S * 1000);
            socket.setSoTimeout(REQUEST_TIMEOUT_S * 1000);
            socket.getOutputStream().write(JDWP_HANDSHAKE.getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            byte[] buf = new byte[64];
            int read = socket.getInputStream().read(buf);
            if (read <= 0) {
                return null;
            }
            return new String(buf, 0, read, StandardCharsets.US_ASCII);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * VNC's RFB protocol handshake directly reveals whether a server requires a password at all,
     * without needing to actually attempt a login. On connect, the server sends a fixed 12-byte
     * version banner ("RFB 003.008\n" or similar); the client echoes a version back; the server
     * then replies with a 1-byte count of supported security types followed by that many 1-byte
     * type codes (RFB 3.7+). A server offering only type 1 ("None") grants a connection with zero
     * authentication at all - direct remote desktop access. Captured as raw bytes-as-string, same
     * style as probeRedis/probeJdwpPort; the decision logic below inspects specific byte offsets
     * rather than treating this as text.
     */
    private String probeVnc(String hostname) {
        HostnameRateLimiter.shared().acquire(hostname);
        try (Socket socket = new Socket()) {
            java.net.InetAddress resolved = SafeAddressValidator.resolveSafeAddress(hostname);
            socket.connect(new InetSocketAddress(resolved, 5900), ALT_PORT_CONNECT_TIMEOUT_S * 1000);
            socket.setSoTimeout(REQUEST_TIMEOUT_S * 1000);
            byte[] banner = new byte[12];
            int bannerRead = socket.getInputStream().readNBytes(banner, 0, 12);
            if (bannerRead < 12) {
                return null;
            }
            // Echo the server's own version back - the standard RFB client-version-reply step,
            // required before the server will send its security-type list.
            socket.getOutputStream().write(banner);
            socket.getOutputStream().flush();
            byte[] secTypes = new byte[16];
            int secRead = socket.getInputStream().read(secTypes);
            if (secRead <= 0) {
                return null;
            }
            byte[] result = new byte[12 + secRead];
            System.arraycopy(banner, 0, result, 0, 12);
            System.arraycopy(secTypes, 0, result, 12, secRead);
            return new String(result, 0, result.length, StandardCharsets.ISO_8859_1);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * SNMPv1 GetRequest for sysDescr.0 (OID 1.3.6.1.2.1.1.1.0) with the well-known default
     * community string "public" - the first and only UDP (rather than TCP/HTTP) probe in this
     * module, since SNMP has no TCP transport. A device with a different (correctly secured)
     * community string silently drops an unrecognized-community request per the SNMP spec -
     * there's no auth-rejection response to distinguish from a timeout, so getting ANY response
     * back to this specific "public" request is itself the positive signal, same reasoning as
     * probeRedis's own "a real server never produces this null result" logic. The request bytes
     * below are a fixed, hand-built BER/ASN.1 encoding (SNMP's wire format) - deterministic given
     * a fixed community string, OID, and request-id, so there's no need to build this
     * dynamically.
     */
    private static final byte[] SNMP_GET_SYSDESCR_PUBLIC = {
        0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6C, 0x69, 0x63, (byte) 0xA0, 0x19, 0x02, 0x01,
        0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01,
        0x01, 0x01, 0x00, 0x05, 0x00
    };

    private String probeSnmp(String hostname) {
        HostnameRateLimiter.shared().acquire(hostname);
        try (DatagramSocket socket = new DatagramSocket()) {
            java.net.InetAddress resolved = SafeAddressValidator.resolveSafeAddress(hostname);
            socket.setSoTimeout(ALT_PORT_CONNECT_TIMEOUT_S * 1000);
            DatagramPacket request =
                    new DatagramPacket(SNMP_GET_SYSDESCR_PUBLIC, SNMP_GET_SYSDESCR_PUBLIC.length, resolved, 161);
            socket.send(request);
            byte[] buf = new byte[1024];
            DatagramPacket response = new DatagramPacket(buf, buf.length);
            socket.receive(response);
            if (response.getLength() <= 0) {
                return null;
            }
            return new String(buf, 0, response.getLength(), StandardCharsets.ISO_8859_1);
        } catch (Exception e) {
            return null;
        }
    }
}
