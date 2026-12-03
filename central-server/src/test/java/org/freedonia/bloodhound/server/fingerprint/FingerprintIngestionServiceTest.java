package org.freedonia.bloodhound.server.fingerprint;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class FingerprintIngestionServiceTest {

    private final FingerprintRepository repository = mock(FingerprintRepository.class);
    private final FingerprintIngestionService service = new FingerprintIngestionService(repository);
    private final UUID targetId = UUID.randomUUID();

    @Test
    void upsertsOneRowPerFingerprintEntry() {
        Map<String, Object> rawMetadata = Map.of(
                "fingerprints",
                List.of(
                        Map.of(
                                "hostname", "example.com",
                                "technologies",
                                        List.of(Map.of("name", "WordPress", "category", "CMS", "version", "6.4.2")),
                                "hostingProvider", "Hetzner Online GmbH",
                                "hostingAsn", "AS24940",
                                "hostingAsnOrg", "HETZNER-AS, DE",
                                "thirdPartyOrigins", List.of("https://www.googletagmanager.com")),
                        Map.of(
                                "hostname", "www.example.com",
                                "technologies", List.of())));

        service.ingest(targetId, rawMetadata);

        verify(repository).upsert(
                eq(targetId),
                eq("example.com"),
                eq(List.of(new Technology("WordPress", "CMS", "6.4.2"))),
                eq("Hetzner Online GmbH"),
                eq("AS24940"),
                eq("HETZNER-AS, DE"),
                eq(List.of("https://www.googletagmanager.com")));
        verify(repository)
                .upsert(eq(targetId), eq("www.example.com"), eq(List.of()), eq(null), eq(null), eq(null), eq(List.of()));
    }

    @Test
    void technologyWithoutVersion_ingestedWithNullVersionNotOmitted() {
        // Confirms the common case (no version signal in the raw data) round-trips cleanly
        // rather than throwing on a missing "version" key.
        Map<String, Object> rawMetadata = Map.of(
                "fingerprints",
                List.of(Map.of(
                        "hostname", "example.com",
                        "technologies", List.of(Map.of("name", "jQuery", "category", "JS_LIBRARY")))));

        service.ingest(targetId, rawMetadata);

        verify(repository)
                .upsert(
                        eq(targetId),
                        eq("example.com"),
                        eq(List.of(new Technology("jQuery", "JS_LIBRARY", null))),
                        eq(null),
                        eq(null),
                        eq(null),
                        eq(List.of()));
    }

    @Test
    void missingThirdPartyOrigins_ingestedAsEmptyList() {
        Map<String, Object> rawMetadata =
                Map.of("fingerprints", List.of(Map.of("hostname", "example.com", "technologies", List.of())));

        service.ingest(targetId, rawMetadata);

        verify(repository)
                .upsert(eq(targetId), eq("example.com"), eq(List.of()), eq(null), eq(null), eq(null), eq(List.of()));
    }

    @Test
    void entryWithoutHostname_isSkipped() {
        service.ingest(targetId, Map.of("fingerprints", List.of(Map.of("technologies", List.of()))));

        verify(repository, never()).upsert(any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    void nullOrEmptyRawMetadata_doesNothing() {
        service.ingest(targetId, null);
        service.ingest(targetId, Map.of());

        verify(repository, never()).upsert(any(), any(), any(), any(), any(), any(), any());
    }

    /**
     * Stored fingerprint replacement: an evaluated host's row is replaced whole (upsert), so a
     * technology it no longer shows - e.g. one that was only ever its redirect destination's - is
     * gone from the row. The SQL itself (ON CONFLICT ... DO UPDATE SET technologies = EXCLUDED...)
     * replaces rather than merges; this pins that evaluated entries take that path.
     */
    @Test
    void evaluatedHost_replacesItsStoredRow() {
        service.ingest(targetId, Map.of(
                "fingerprints",
                List.of(Map.of(
                        "hostname", "example.com",
                        "technologies", List.of(Map.of("name", "nginx", "category", "WEB_SERVER", "version", "1.18.0")),
                        "evaluated", true,
                        "response", Map.of("kind", "NO_DOCUMENT", "reason", "off-host-redirect",
                                "redirectsTo", "https://www.example.com/")))));

        verify(repository).upsert(
                eq(targetId), eq("example.com"), eq(List.of(new Technology("nginx", "WEB_SERVER", "1.18.0"))),
                eq(null), eq(null), eq(null), eq(List.of()));
        verify(repository, never()).insertIfAbsent(any(), any(), any(), any(), any(), any(), any());
    }

    /** A 5xx/WAF-challenge run says nothing about what the host runs: its stored row (and so its TECH_* findings) is kept. */
    @Test
    void notGradeableHost_keepsItsStoredRow_onlyInsertsWhenItHasNone() {
        service.ingest(targetId, Map.of(
                "fingerprints",
                List.of(Map.of(
                        "hostname", "shop.example.com",
                        "technologies", List.of(Map.of("name", "Cloudflare", "category", "CDN")),
                        "evaluated", false))));

        verify(repository, never()).upsert(any(), any(), any(), any(), any(), any(), any());
        verify(repository).insertIfAbsent(
                eq(targetId), eq("shop.example.com"), eq(List.of(new Technology("Cloudflare", "CDN", null))),
                eq(null), eq(null), eq(null), eq(List.of()));
    }

    @Test
    void hostsThatNoLongerResolve_haveTheirRowsDeleted() {
        service.ingest(targetId, Map.of(
                "fingerprints", List.of(Map.of("hostname", "example.com", "technologies", List.of())),
                "hostsWithoutAddress", List.of("old.example.com")));

        verify(repository).deleteHosts(targetId, List.of("old.example.com"));
    }

    @Test
    void noHostsWithoutAddress_deletesNothing() {
        service.ingest(targetId, Map.of("fingerprints", List.of(Map.of("hostname", "example.com", "technologies", List.of()))));

        verify(repository, never()).deleteHosts(any(), any());
    }
}
