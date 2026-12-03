package org.freedonia.bloodhound.server.jobqueue;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.freedonia.bloodhound.server.target.Target;
import org.freedonia.bloodhound.server.target.TargetRepository;
import org.junit.jupiter.api.Test;

class ScanAutoSchedulerTest {

    private final TargetRepository targetRepository = mock(TargetRepository.class);
    private final ScanRunRepository scanRunRepository = mock(ScanRunRepository.class);
    private final ScanRunService scanRunService = mock(ScanRunService.class);
    private final ScanAutoScheduler scheduler =
            new ScanAutoScheduler(targetRepository, scanRunRepository, scanRunService, Duration.ofHours(20));

    private Target due(String authorizationStatus) {
        Target target = new Target(UUID.randomUUID(), UUID.randomUUID(), "example.test", "OWN",
                authorizationStatus, 86400, Instant.now().minusSeconds(60), true, Instant.now(), null);
        when(targetRepository.findDueForScan()).thenReturn(List.of(target));
        return target;
    }

    @Test
    void authorizedTarget_neverDeepScanned_getsScheduledDeepScan() {
        Target target = due("AUTHORIZED");
        when(scanRunRepository.findLastStartedAtWithModule(eq(target.id()), any())).thenReturn(Optional.empty());

        scheduler.sweep();

        verify(scanRunService).createDeepScan(target.id(), "SCHEDULED", null);
        verify(scanRunService, never()).createTriggeredScan(any(), anyString());
        verify(targetRepository).touchNextScanAt(eq(target.id()), any());
    }

    @Test
    void authorizedTarget_lastDeepScanADayAgo_getsDeepScan() {
        Target target = due("AUTHORIZED");
        when(scanRunRepository.findLastStartedAtWithModule(eq(target.id()), any()))
                .thenReturn(Optional.of(Instant.now().minus(Duration.ofHours(24))));

        scheduler.sweep();

        verify(scanRunService).createDeepScan(target.id(), "SCHEDULED", null);
    }

    @Test
    void authorizedTarget_deepScannedRecently_getsRegularScanOnly() {
        Target target = due("AUTHORIZED");
        when(scanRunRepository.findLastStartedAtWithModule(eq(target.id()), any()))
                .thenReturn(Optional.of(Instant.now().minus(Duration.ofHours(6))));

        scheduler.sweep();

        verify(scanRunService).createTriggeredScan(target.id(), "SCHEDULED");
        verify(scanRunService, never()).createDeepScan(any(), anyString(), any());
    }

    @Test
    void unauthorizedTarget_neverGetsDeepScan() {
        Target target = due("UNAUTHORIZED");

        scheduler.sweep();

        verify(scanRunService).createTriggeredScan(target.id(), "SCHEDULED");
        verify(scanRunService, never()).createDeepScan(any(), anyString(), any());
        verify(scanRunService, never()).createDeepScan(any(), any(UUID.class));
    }

    @Test
    void targetWithRunInFlight_isSkipped() {
        Target target = due("AUTHORIZED");
        when(scanRunRepository.existsRunningForTarget(target.id())).thenReturn(true);

        scheduler.sweep();

        verify(scanRunService, never()).createDeepScan(any(), anyString(), any());
        verify(scanRunService, never()).createTriggeredScan(any(), anyString());
        verify(targetRepository, never()).touchNextScanAt(any(), any());
    }
}
