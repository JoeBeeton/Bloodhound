package org.freedonia.bloodhound.common.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;

/**
 * Redirect following and the SSRF check per hop, against a mocked HttpClient. The client is
 * stubbed at {@code sendAsync} (not {@code send}): SafeHttpGet runs every exchange through
 * sendAsync so it can enforce a total deadline - what that deadline does against a real slow
 * server is SafeHttpGetDeadlineTest's subject, not this class's.
 */
class SafeHttpGetTest {

    /** Far longer than any of these mocked exchanges takes - the deadline is not what's under test here. */
    private static final Duration TOTAL = Duration.ofSeconds(30);

    private static <T> CompletableFuture<HttpResponse<T>> done(HttpResponse<T> response) {
        return CompletableFuture.completedFuture(response);
    }

    @SuppressWarnings("unchecked")
    private HttpResponse<String> response(int status, Map<String, List<String>> headers) {
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(status);
        when(response.headers()).thenReturn(java.net.http.HttpHeaders.of(headers, (a, b) -> true));
        return response;
    }

    @Test
    void nonRedirectResponse_returnedDirectly_noSecondRequest() throws Exception {
        HttpClient client = mock(HttpClient.class);
        HttpResponse<String> ok = response(200, Map.of());
        doReturn(done(ok)).when(client).sendAsync(any(HttpRequest.class), any());

        HttpResponse<String> result = SafeHttpGet.get(
                client, "https://8.8.8.8/page", Duration.ofSeconds(5), TOTAL, "test-agent", HttpResponse.BodyHandlers.ofString(), 5);

        assertEquals(200, result.statusCode());
    }

    @Test
    void redirectResponse_followsToLocation_revalidatingTheNewHost() throws Exception {
        HttpClient client = mock(HttpClient.class);
        HttpResponse<String> redirect = response(302, Map.of("location", List.of("https://1.1.1.1/final")));
        HttpResponse<String> finalResponse = response(200, Map.of());
        doReturn(done(redirect), done(finalResponse)).when(client).sendAsync(any(HttpRequest.class), any());

        HttpResponse<String> result = SafeHttpGet.get(
                client, "https://8.8.8.8/start", Duration.ofSeconds(5), TOTAL, "test-agent", HttpResponse.BodyHandlers.ofString(), 5);

        assertEquals(200, result.statusCode());
    }

    @Test
    void redirectToUnsafeHost_refusesToFollow() throws Exception {
        HttpClient client = mock(HttpClient.class);
        HttpResponse<String> redirect = response(302, Map.of("location", List.of("http://127.0.0.1/internal")));
        doReturn(done(redirect)).when(client).sendAsync(any(HttpRequest.class), any());

        IOException e = assertThrows(
                IOException.class,
                () -> SafeHttpGet.get(
                        client,
                        "https://8.8.8.8/start",
                        Duration.ofSeconds(5),
                        TOTAL,
                        "test-agent",
                        HttpResponse.BodyHandlers.ofString(),
                        5));
        assertTrue(e.getMessage().contains("private/loopback/reserved"));
    }

    @Test
    void unsafeHostOnFirstRequest_neverSendsAnything() {
        HttpClient client = mock(HttpClient.class);

        assertThrows(
                IOException.class,
                () -> SafeHttpGet.get(
                        client,
                        "http://169.254.169.254/latest/meta-data/",
                        Duration.ofSeconds(5),
                        TOTAL,
                        "test-agent",
                        HttpResponse.BodyHandlers.ofString(),
                        5));
    }

    @Test
    void redirectWithNoLocationHeader_returnsTheRedirectResponseAsIs() throws Exception {
        HttpClient client = mock(HttpClient.class);
        HttpResponse<String> redirectNoLocation = response(302, Map.of());
        doReturn(done(redirectNoLocation)).when(client).sendAsync(any(HttpRequest.class), any());

        HttpResponse<String> result = SafeHttpGet.get(
                client, "https://8.8.8.8/start", Duration.ofSeconds(5), TOTAL, "test-agent", HttpResponse.BodyHandlers.ofString(), 5);

        assertEquals(302, result.statusCode());
    }

    @Test
    void exceedsMaxRedirects_throws() throws Exception {
        HttpClient client = mock(HttpClient.class);
        HttpResponse<String> alwaysRedirects = response(302, Map.of("location", List.of("https://8.8.8.8/loop")));
        doReturn(done(alwaysRedirects)).when(client).sendAsync(any(HttpRequest.class), any());

        assertThrows(
                IOException.class,
                () -> SafeHttpGet.get(
                        client,
                        "https://8.8.8.8/start",
                        Duration.ofSeconds(5),
                        TOTAL,
                        "test-agent",
                        HttpResponse.BodyHandlers.ofString(),
                        2));
    }

    @Test
    void getWithRedirectChainHeaders_unionsHeadersFromEveryHop_laterHopWinsOnConflict() throws Exception {
        HttpClient client = mock(HttpClient.class);
        HttpResponse<String> redirect =
                response(301, Map.of("location", List.of("https://1.1.1.1/final"), "x-redirect-by", List.of("WordPress")));
        HttpResponse<String> finalResponse = response(200, Map.of("x-final-only", List.of("yes")));
        doReturn(done(redirect), done(finalResponse)).when(client).sendAsync(any(HttpRequest.class), any());

        SafeHttpGet.RedirectChainResult<String> result = SafeHttpGet.getWithRedirectChainHeaders(
                client, "https://8.8.8.8/start", Duration.ofSeconds(5), TOTAL, "test-agent", HttpResponse.BodyHandlers.ofString(), 5);

        assertEquals(200, result.response().statusCode());
        assertEquals("WordPress", result.allHopHeaders().get("x-redirect-by"));
        assertEquals("yes", result.allHopHeaders().get("x-final-only"));
    }

    private static final java.util.function.Predicate<java.net.URI> SAME_HOST_8888 =
            next -> "8.8.8.8".equals(next.getHost());

    @Test
    void getFollowingOnly_stopsAtTheFirstRedirectThePolicyDeclines_withoutRequestingIt() throws Exception {
        HttpClient client = mock(HttpClient.class);
        HttpResponse<String> sameHost = response(
                301, Map.of("location", List.of("/en/"), "set-cookie", List.of("a=1", "b=2")));
        HttpResponse<String> offHost = response(302, Map.of("location", List.of("https://1.1.1.1/login")));
        doReturn(done(sameHost), done(offHost)).when(client).sendAsync(any(HttpRequest.class), any());

        SafeHttpGet.HopChain<String> chain = SafeHttpGet.getFollowingOnly(
                client, "https://8.8.8.8/", Duration.ofSeconds(5), TOTAL, "test-agent",
                HttpResponse.BodyHandlers.ofString(), 5, SAME_HOST_8888);

        assertEquals(2, chain.hops().size());
        assertEquals("https://8.8.8.8/en/", chain.hops().get(1).uri().toString());
        assertEquals(List.of("a=1", "b=2"), chain.hops().get(0).headers().allValues("set-cookie"));
        assertEquals(302, chain.lastResponse().statusCode());
        assertEquals("https://1.1.1.1/login", chain.unfollowedRedirect().toString());
        org.mockito.Mockito.verify(client, org.mockito.Mockito.times(2)).sendAsync(any(HttpRequest.class), any());
    }

    /** {@link SafeHttpGet#get} throws here; for a caller describing the host, a same-host loop is an answer. */
    @Test
    void getFollowingOnly_exhaustedBudget_returnsTheChainInsteadOfThrowing() throws Exception {
        HttpClient client = mock(HttpClient.class);
        HttpResponse<String> loop = response(302, Map.of("location", List.of("https://8.8.8.8/loop")));
        doReturn(done(loop)).when(client).sendAsync(any(HttpRequest.class), any());

        SafeHttpGet.HopChain<String> chain = SafeHttpGet.getFollowingOnly(
                client, "https://8.8.8.8/", Duration.ofSeconds(5), TOTAL, "test-agent",
                HttpResponse.BodyHandlers.ofString(), 2, SAME_HOST_8888);

        assertEquals(3, chain.hops().size());
        assertTrue(chain.redirectLimitReached());
        assertEquals(null, chain.unfollowedRedirect());
    }

    /** The policy only narrows what is followed: an accepted hop still gets the SSRF check. */
    @Test
    void getFollowingOnly_acceptedHopToUnsafeHost_stillRefused() {
        HttpClient client = mock(HttpClient.class);
        HttpResponse<String> redirect = response(302, Map.of("location", List.of("http://127.0.0.1/internal")));
        doReturn(done(redirect)).when(client).sendAsync(any(HttpRequest.class), any());

        IOException e = assertThrows(
                IOException.class,
                () -> SafeHttpGet.getFollowingOnly(
                        client, "https://8.8.8.8/", Duration.ofSeconds(5), TOTAL, "test-agent",
                        HttpResponse.BodyHandlers.ofString(), 5, next -> true));
        assertTrue(e.getMessage().contains("private/loopback/reserved"));
    }

    @Test
    void readCappedBytes_underTheCap_returnsEverything() throws Exception {
        byte[] data = {1, 2, 3, 4, 5};

        byte[] result = SafeHttpGet.readCappedBytes(new ByteArrayInputStream(data), 100);

        assertEquals(5, result.length);
    }

    @Test
    void readCappedBytes_overTheCap_truncatesSilently_ratherThanThrowing() throws Exception {
        byte[] data = new byte[1000];

        byte[] result = SafeHttpGet.readCappedBytes(new ByteArrayInputStream(data), 10);

        assertEquals(10, result.length);
    }

    @Test
    void readCappedUtf8_overTheCap_truncatesAtTheByteBoundary() throws Exception {
        String text = "hello world";

        String result = SafeHttpGet.readCappedUtf8(
                new ByteArrayInputStream(text.getBytes(java.nio.charset.StandardCharsets.UTF_8)), 5);

        assertEquals("hello", result);
    }
}
