package org.freedonia.bloodhound.server.whois;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.freedonia.bloodhound.server.findings.FindingPayload;
import org.junit.jupiter.api.Test;

class WhoisIngestionServiceTest {

    private final WhoisRecordRepository repository = mock(WhoisRecordRepository.class);
    private final WhoisIngestionService service = new WhoisIngestionService(repository);
    private final UUID targetId = UUID.randomUUID();

    private void previousRegistrar(String registrar) {
        when(repository.findLatest(targetId)).thenReturn(Optional.of(new WhoisRecord(
                UUID.randomUUID(), targetId, Instant.now(), registrar, null, null, null, List.of())));
    }

    @Test
    void registrarChange_onApexTarget_isKeyedOnTheHostnameAsBefore() {
        previousRegistrar("Registrar A");

        List<FindingPayload> findings = service.ingestAndSynthesizeFindings(
                targetId, "example.com", Map.of("registrar", "Registrar B", "queriedDomain", "example.com"), List.of());

        assertThat(findings).singleElement().satisfies(f -> {
            assertThat(f.ruleId()).isEqualTo("WHOIS_REGISTRANT_CHANGED");
            assertThat(f.affectedAsset()).isEqualTo("example.com");
        });
    }

    /** A sub-domain target's WHOIS facts are the registrable domain's - the asset says so. */
    @Test
    void registrarChange_onSubdomainTarget_namesTheRegistrableDomain() {
        previousRegistrar("Registrar A");

        List<FindingPayload> findings = service.ingestAndSynthesizeFindings(
                targetId, "app.example.co.uk",
                Map.of("registrar", "Registrar B", "queriedDomain", "example.co.uk"), List.of());

        assertThat(findings).singleElement().extracting(FindingPayload::affectedAsset).isEqualTo("example.co.uk");
    }

    @Test
    void metadataWithoutQueriedDomain_fallsBackToTheHostname() {
        previousRegistrar("Registrar A");

        List<FindingPayload> findings = service.ingestAndSynthesizeFindings(
                targetId, "example.com", Map.of("registrar", "Registrar B"), List.of());

        assertThat(findings).singleElement().extracting(FindingPayload::affectedAsset).isEqualTo("example.com");
    }
}
