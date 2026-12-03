package org.freedonia.bloodhound.worker.modules.subdomain;

import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import org.freedonia.bloodhound.common.net.SafeAddressValidator;
import org.freedonia.bloodhound.common.net.SafeHttpGet;
import org.freedonia.bloodhound.common.net.ScanUserAgent;

/**
 * Fetch side of cloud-bucket public-listing exposure detection. Same shape
 * as {@link DanglingCnameChecker}: cheap for the overwhelming majority of
 * hostnames (no CNAME, or a CNAME matching no known cloud-storage provider)
 * since {@link CloudBucketDecisionLogic#matchProvider} is a pure local check
 * done before any network call; a confirmation GET only happens for the
 * small subset whose CNAME actually points at a known bucket provider.
 */
class CloudBucketChecker {

    /**
     * @param inconclusive the CNAME points at a known bucket provider but the listing fetch got no
     *     response (or overran its wait) - not "checked, not listable"; the caller keeps an open
     *     EXPOSURE_CLOUD_BUCKET_PUBLIC_LISTING open. provider/checkUrl may be null when the check
     *     overran before reporting them
     */
    record Result(
            CloudBucketDecisionLogic.Provider provider, String checkUrl, boolean publiclyListable, boolean inconclusive) {
        Result(CloudBucketDecisionLogic.Provider provider, String checkUrl, boolean publiclyListable) {
            this(provider, checkUrl, publiclyListable, false);
        }
    }

    private static final int POOL_SIZE = 10;
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /**
     * Connect + headers + body for one bucket-listing fetch - see SafeHttpGet#send for why
     * {@link #TIMEOUT} on the request is not that. Inside the 30 seconds {@link #checkAll} waits
     * for each check, so a host that stalls mid-body ends its own fetch (and frees its pool
     * thread and connection) instead of being abandoned still running.
     */
    private static final Duration TOTAL_DEADLINE = Duration.ofSeconds(25);

    private final HttpClient client = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();

    /** check URL -> response, or null when the fetch got no response at all. */
    private final Function<String, CappedResponse> fetcher;

    CloudBucketChecker() {
        this.fetcher = this::get;
    }

    /** For tests: a fake fetch instead of a live GET. */
    CloudBucketChecker(Function<String, CappedResponse> fetcher) {
        this.fetcher = fetcher;
    }

    Map<String, Result> checkAll(Map<String, String> hostnameToCname) {
        if (hostnameToCname.isEmpty()) {
            return Map.of();
        }
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(POOL_SIZE, hostnameToCname.size()));
        try {
            Map<String, Future<Optional<Result>>> futures = new LinkedHashMap<>();
            for (Map.Entry<String, String> entry : hostnameToCname.entrySet()) {
                futures.put(entry.getKey(), pool.submit(() -> checkOne(entry.getKey(), entry.getValue())));
            }
            Map<String, Result> results = new LinkedHashMap<>();
            for (Map.Entry<String, Future<Optional<Result>>> entry : futures.entrySet()) {
                try {
                    entry.getValue().get(30, TimeUnit.SECONDS).ifPresent(r -> results.put(entry.getKey(), r));
                } catch (Exception e) {
                    // Overran its wait or threw: never a false positive, never fails the batch,
                    // but also not "checked, not listable" - see Result#inconclusive.
                    results.put(entry.getKey(), new Result(null, null, false, true));
                }
            }
            return results;
        } finally {
            pool.shutdownNow();
        }
    }

    private Optional<Result> checkOne(String hostname, String cnameTarget) {
        Optional<CloudBucketDecisionLogic.Match> match = CloudBucketDecisionLogic.matchProvider(hostname, cnameTarget);
        if (match.isEmpty()) {
            return Optional.empty();
        }
        CappedResponse response = fetcher.apply(match.get().checkUrl());
        if (response == null) {
            return Optional.of(new Result(match.get().provider(), match.get().checkUrl(), false, true));
        }
        boolean listable = CloudBucketDecisionLogic.isPubliclyListable(response.statusCode(), response.body());
        return Optional.of(new Result(match.get().provider(), match.get().checkUrl(), listable));
    }

    record CappedResponse(int statusCode, String body) {}

    /** A bucket-listing response only needs enough to see whether it looks like a directory listing - not the full (potentially huge, for a truly public bucket) object list. */
    private static final int BODY_CHAR_CAP = 300_000;

    private CappedResponse get(String url) {
        try {
            URI uri = URI.create(url);
            // SSRF guard: this URL's host is a bucket endpoint derived from a discovered
            // subdomain's CNAME, never validated the way a user-submitted target hostname
            // is - see SafeAddressValidator's javadoc.
            SafeAddressValidator.requireSafeIfResolvable(uri.getHost());
            HttpRequest request =
                    HttpRequest.newBuilder(uri).timeout(TIMEOUT).header("User-Agent", ScanUserAgent.VALUE).GET().build();
            // ofInputStream()+readCappedUtf8, not ofString(): a security review found ofString()
            // buffers the ENTIRE response into memory with no size limit - a scanned target
            // could stream gigabytes within the request timeout and exhaust the shared worker
            // JVM's heap.
            HttpResponse<InputStream> response = SafeHttpGet.send(client, request, HttpResponse.BodyHandlers.ofInputStream(), TOTAL_DEADLINE);
            return new CappedResponse(response.statusCode(), SafeHttpGet.readCappedUtf8(response.body(), BODY_CHAR_CAP));
        } catch (Exception e) {
            return null;
        }
    }
}
