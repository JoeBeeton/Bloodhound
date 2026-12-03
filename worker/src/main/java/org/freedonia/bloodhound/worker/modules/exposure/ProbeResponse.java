package org.freedonia.bloodhound.worker.modules.exposure;

/**
 * body is capped at ExposedPathFetcher.BODY_LIMIT_BYTES and is always "" for skipBody probes
 * (heapdump). {@code url} is the exact request URL this response came from - null only for
 * {@link #unreachable()}, since every real probe attempt knows the URL it just tried regardless
 * of outcome. Carried through to {@link ExposedPathDecisionLogic}'s evidence so a finding points
 * at exactly where it was found, not just "this hostname, somewhere". {@code location} is the raw
 * Location header (probes never follow redirects), or null - used to tell a host that redirects
 * every path somewhere else from one that answered for itself, see
 * {@link ExposedPathDecisionLogic#unevaluatedRules}.
 */
public record ProbeResponse(int status, String contentType, Long contentLength, String body, String url, String location) {

    /** Test convenience - production code always knows (and passes) the URL it just probed. */
    ProbeResponse(int status, String contentType, Long contentLength, String body) {
        this(status, contentType, contentLength, body, null, null);
    }

    ProbeResponse(int status, String contentType, Long contentLength, String body, String url) {
        this(status, contentType, contentLength, body, url, null);
    }

    static ProbeResponse unreachable() {
        return new ProbeResponse(-1, null, null, null, null, null);
    }

    boolean isReachable() {
        return status >= 0;
    }
}
