package org.freedonia.bloodhound.worker.modules.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.freedonia.bloodhound.worker.modules.subdomain.SubdomainDnsResolver.HostAnswer;
import org.junit.jupiter.api.Test;

class FingerprintModuleTest {

    @Test
    void onlyHostsThatDefinitivelyDoNotResolveAndDidNotAnswerAreReportedGone() {
        Map<String, HostAnswer<List<String>>> answers = new LinkedHashMap<>();
        answers.put("gone.example.com", HostAnswer.absent());
        answers.put("flaky-dns.example.com", HostAnswer.unknown());
        answers.put("down.example.com", HostAnswer.found(List.of("192.0.2.10")));
        // Split-horizon or a race: DNS said absent but the fetch got through - it exists.
        answers.put("answered.example.com", HostAnswer.absent());

        assertThat(FingerprintModule.hostsWithoutAddress(answers, List.of("answered.example.com")))
                .containsExactly("gone.example.com");
    }
}
