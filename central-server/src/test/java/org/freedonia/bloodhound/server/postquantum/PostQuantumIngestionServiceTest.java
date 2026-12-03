package org.freedonia.bloodhound.server.postquantum;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class PostQuantumIngestionServiceTest {

    private final PostQuantumStatusRepository repository = mock(PostQuantumStatusRepository.class);
    private final PostQuantumIngestionService service = new PostQuantumIngestionService(repository);
    private final UUID targetId = UUID.randomUUID();

    private void ingest(Map<?, ?> byHost) {
        Map<String, Object> rawMetadata = new HashMap<>();
        rawMetadata.put("postQuantumByHost", byHost);
        service.ingest(targetId, "example.com", rawMetadata);
    }

    /** One host whose status entry is {@code entry} - a HashMap so it can hold nulls and odd types. */
    private void ingestOne(String hostname, Object entry) {
        Map<Object, Object> byHost = new HashMap<>();
        byHost.put(hostname, entry);
        ingest(byHost);
    }

    private static Map<String, Object> entry(Object status, Object group) {
        Map<String, Object> entry = new HashMap<>();
        entry.put("status", status);
        if (group != null) {
            entry.put("group", group);
        }
        return entry;
    }

    @Test
    void everyValidStatus_upsertedOncePerHost() {
        ingest(Map.of(
                "example.com", Map.of("status", "SUPPORTED", "group", "X25519MLKEM768"),
                "api.example.com", Map.of("status", "NOT_SUPPORTED"),
                "old.example.com", Map.of("status", "NO_TLS13"),
                "flaky.example.com", Map.of("status", "UNKNOWN")));

        verify(repository).upsert(targetId, "example.com", "SUPPORTED", "X25519MLKEM768");
        verify(repository).upsert(targetId, "api.example.com", "NOT_SUPPORTED", null);
        verify(repository).upsert(targetId, "old.example.com", "NO_TLS13", null);
        verify(repository).upsert(targetId, "flaky.example.com", "UNKNOWN", null);
    }

    @Test
    void everyKnownGroup_acceptedWithSupported() {
        ingest(Map.of(
                "a.example.com", Map.of("status", "SUPPORTED", "group", "X25519MLKEM768"),
                "b.example.com", Map.of("status", "SUPPORTED", "group", "SecP256r1MLKEM768"),
                "c.example.com", Map.of("status", "SUPPORTED", "group", "SecP384r1MLKEM1024")));

        verify(repository, times(3)).upsert(eq(targetId), anyString(), eq("SUPPORTED"), anyString());
    }

    @Test
    void supportedWithoutAGroup_storedWithNullGroup() {
        ingestOne("example.com", Map.of("status", "SUPPORTED"));

        verify(repository).upsert(targetId, "example.com", "SUPPORTED", null);
    }

    @Test
    void hostnameNormalised_lowercasedAndTrailingDotDropped() {
        ingestOne("API.Example.COM.", Map.of("status", "NO_TLS13"));

        verify(repository).upsert(targetId, "api.example.com", "NO_TLS13", null);
    }

    @Test
    void badStatus_ignored() {
        ingest(Map.of(
                "a.example.com", Map.of("status", "PWNED"),
                "b.example.com", Map.of("status", "supported"),
                "c.example.com", Map.of("status", ""),
                "d.example.com", Map.of("group", "X25519MLKEM768")));

        verifyNoInteractions(repository);
    }

    @Test
    void unknownGroup_ignored() {
        ingest(Map.of(
                "a.example.com", Map.of("status", "SUPPORTED", "group", "X25519Kyber768Draft00"),
                "b.example.com", Map.of("status", "SUPPORTED", "group", "<script>alert(1)</script>"),
                "c.example.com", Map.of("status", "SUPPORTED", "group", "x25519mlkem768")));

        verifyNoInteractions(repository);
    }

    @Test
    void groupWithANonSupportedStatus_ignored() {
        ingest(Map.of(
                "a.example.com", Map.of("status", "NOT_SUPPORTED", "group", "X25519MLKEM768"),
                "b.example.com", Map.of("status", "NO_TLS13", "group", "X25519MLKEM768"),
                "c.example.com", Map.of("status", "UNKNOWN", "group", "SecP256r1MLKEM768")));

        verifyNoInteractions(repository);
    }

    @Test
    void foreignHostname_ignored_ownHostsStillStored() {
        ingest(Map.of(
                "example.org", Map.of("status", "SUPPORTED", "group", "X25519MLKEM768"),
                "example.com.example.test", Map.of("status", "SUPPORTED", "group", "X25519MLKEM768"),
                "www.example.com", Map.of("status", "NO_TLS13")));

        verify(repository).upsert(targetId, "www.example.com", "NO_TLS13", null);
        verify(repository, times(1)).upsert(any(), any(), any(), any());
    }

    @Test
    void suffixLookalike_notASubdomain_ignored() {
        // Ends with the target's name but is not under it: a plain endsWith("example.test") would pass it.
        service.ingest(targetId, "example.test", Map.of("postQuantumByHost", Map.of(
                "notexample.test", Map.of("status", "SUPPORTED", "group", "X25519MLKEM768"))));

        verifyNoInteractions(repository);
    }

    @Test
    void malformedHostname_ignored() {
        ingest(Map.of(
                "central-server#.example.com", Map.of("status", "NO_TLS13"),
                "a b.example.com", Map.of("status", "NO_TLS13"),
                " www.example.com", Map.of("status", "NO_TLS13"),
                "-bad.example.com", Map.of("status", "NO_TLS13"),
                "", Map.of("status", "NO_TLS13"),
                "<b>x</b>.example.com", Map.of("status", "NO_TLS13")));

        verifyNoInteractions(repository);
    }

    @Test
    void overLongHostname_ignored_253Accepted() {
        String label = "a".repeat(63);
        // Every label within HostnamePattern's 63-character limit; only the total length differs.
        String base = label + "." + label + "." + label + ".example.com";
        String exactly253 = "a".repeat(253 - base.length() - 1) + "." + base;
        String over = "a" + exactly253;

        ingest(Map.of(
                exactly253, Map.of("status", "NO_TLS13"),
                over, Map.of("status", "NO_TLS13")));

        verify(repository).upsert(targetId, exactly253, "NO_TLS13", null);
        verify(repository, times(1)).upsert(any(), any(), any(), any());
    }

    @Test
    void tooManyEntries_onlyTheFirstBoundLookedAt() {
        Map<String, Object> byHost = new LinkedHashMap<>();
        for (int i = 0; i < PostQuantumIngestionService.MAX_ENTRIES + 50; i++) {
            byHost.put("h" + i + ".example.com", Map.of("status", "NO_TLS13"));
        }

        ingest(byHost);

        verify(repository, times(PostQuantumIngestionService.MAX_ENTRIES)).upsert(eq(targetId), anyString(), eq("NO_TLS13"), isNull());
        verify(repository, never()).upsert(targetId, "h" + PostQuantumIngestionService.MAX_ENTRIES + ".example.com", "NO_TLS13", null);
    }

    @Test
    void wrongTypesInTheMap_ignored() {
        Map<Object, Object> byHost = new HashMap<>();
        byHost.put(42, Map.of("status", "NO_TLS13"));
        byHost.put("a.example.com", "SUPPORTED");
        byHost.put("b.example.com", List.of("status", "SUPPORTED"));
        byHost.put("c.example.com", null);
        byHost.put("d.example.com", entry(1, null));
        byHost.put("e.example.com", entry(List.of("SUPPORTED"), null));
        byHost.put("f.example.com", entry("SUPPORTED", 7));
        byHost.put("g.example.com", entry("SUPPORTED", Map.of("name", "X25519MLKEM768")));
        byHost.put(null, Map.of("status", "NO_TLS13"));

        ingest(byHost);

        verifyNoInteractions(repository);
    }

    @Test
    void metadataNotAMap_orMissing_orNoTarget_storesNothing() {
        service.ingest(targetId, "example.com", null);
        service.ingest(targetId, "example.com", Map.of());
        service.ingest(targetId, "example.com", Map.of("postQuantumByHost", List.of("example.com")));
        service.ingest(targetId, "example.com", Map.of("postQuantumByHost", "example.com"));
        service.ingest(targetId, null, Map.of("postQuantumByHost", Map.of("example.com", Map.of("status", "NO_TLS13"))));

        verifyNoInteractions(repository);
    }

    @Test
    void sameHostTwiceAfterNormalising_upsertedOnce_lastWins() {
        Map<String, Object> byHost = new LinkedHashMap<>();
        byHost.put("www.example.com", Map.of("status", "NOT_SUPPORTED"));
        byHost.put("WWW.example.com.", Map.of("status", "SUPPORTED", "group", "X25519MLKEM768"));

        ingest(byHost);

        verify(repository).upsert(targetId, "www.example.com", "SUPPORTED", "X25519MLKEM768");
        verify(repository, times(1)).upsert(any(), any(), any(), any());
    }

    @Test
    void reIngestingAHost_upsertsAgain_soTheLatestScanReplacesTheRow() {
        ingestOne("example.com", Map.of("status", "NOT_SUPPORTED"));
        ingestOne("example.com", Map.of("status", "SUPPORTED", "group", "SecP256r1MLKEM768"));

        verify(repository).upsert(targetId, "example.com", "NOT_SUPPORTED", null);
        verify(repository).upsert(targetId, "example.com", "SUPPORTED", "SecP256r1MLKEM768");
    }
}
