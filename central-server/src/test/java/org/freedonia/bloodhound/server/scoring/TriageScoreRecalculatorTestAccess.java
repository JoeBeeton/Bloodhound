package org.freedonia.bloodhound.server.scoring;

import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;

import java.util.UUID;

/** Lets tests outside this package stub ScoreSnapshotService's package-private triage method. */
public final class TriageScoreRecalculatorTestAccess {

    private TriageScoreRecalculatorTestAccess() {}

    /** A real recalculator whose every recompute throws, as a database error would. */
    public static TriageScoreRecalculator withFailingScoring(ScoreSnapshotService mockService) {
        doThrow(new IllegalStateException("simulated scoring failure"))
                .when(mockService)
                .computeAndPersistForTriage(org.mockito.ArgumentMatchers.any(), anyLong());
        return new TriageScoreRecalculator(mockService);
    }

    public static void verifyAttempted(ScoreSnapshotService mockService, UUID targetId) {
        verify(mockService).computeAndPersistForTriage(eq(targetId), anyLong());
    }
}
