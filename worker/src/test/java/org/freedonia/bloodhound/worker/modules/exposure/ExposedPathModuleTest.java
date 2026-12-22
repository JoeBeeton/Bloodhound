package org.freedonia.bloodhound.worker.modules.exposure;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.freedonia.bloodhound.common.scanmodule.HostUnreachableException;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.junit.jupiter.api.Test;

class ExposedPathModuleTest {

    /** The exception type is what central-server's UNREACHABLE-vs-FAILED decision rests on. */
    @Test
    void hostThatNeverAnswers_isReportedUnreachable_notAsAModuleFailure() {
        ExposedPathFetchResult fetched = mock(ExposedPathFetchResult.class);
        when(fetched.baseline()).thenReturn(ProbeResponse.unreachable());
        ExposedPathFetcher fetcher = mock(ExposedPathFetcher.class);
        when(fetcher.fetch("dead.example.com")).thenReturn(fetched);
        ScanContext context =
                new ScanContext(UUID.randomUUID(), "example.com", List.of(), Map.of("host", "dead.example.com"));

        assertThatThrownBy(() -> new ExposedPathModule(fetcher).execute(context))
                .isInstanceOf(HostUnreachableException.class)
                .hasMessageContaining("dead.example.com");
    }
}
