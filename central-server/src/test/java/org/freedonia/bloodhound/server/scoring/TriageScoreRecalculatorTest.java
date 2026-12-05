package org.freedonia.bloodhound.server.scoring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class TriageScoreRecalculatorTest {

    private final ScoreSnapshotService service = mock(ScoreSnapshotService.class);
    private final TriageScoreRecalculator recalculator = new TriageScoreRecalculator(service);
    private final UUID targetId = UUID.randomUUID();

    @Test
    void singleRequest_computesOnce_forThatTarget_withTheCoalesceWindow() {
        recalculator.recalculate(targetId);

        verify(service, times(1)).computeAndPersistForTriage(targetId, TriageScoreRecalculator.COALESCE_WINDOW_SECONDS);
    }

    @Test
    void sequentialRequests_eachRecompute() {
        recalculator.recalculate(targetId);
        recalculator.recalculate(targetId);

        verify(service, times(2)).computeAndPersistForTriage(eq(targetId), anyLong());
    }

    @Test
    void scoringFailure_isSwallowed_andDoesNotWedgeTheTarget() {
        doThrow(new IllegalStateException("db down")).when(service).computeAndPersistForTriage(any(), anyLong());

        assertThatCode(() -> recalculator.recalculate(targetId)).doesNotThrowAnyException();
        assertThatCode(() -> recalculator.recalculate(targetId)).doesNotThrowAnyException();

        // The running flag was released after the first failure, so the second request computed too.
        verify(service, times(2)).computeAndPersistForTriage(eq(targetId), anyLong());
    }

    /**
     * A bulk dismiss: many requests for one target while a recompute is in progress. They must
     * not each run their own recompute, but one recompute must start after all of them marked the
     * target, so the change each of them committed is in the final score - and it must have
     * finished by the time every request has returned.
     */
    @Test
    void burstWhileComputing_foldsIntoOneFollowUpRecompute_finishedBeforeAllRequestsReturn() throws Exception {
        CountDownLatch firstComputeStarted = new CountDownLatch(1);
        CountDownLatch releaseFirstCompute = new CountDownLatch(1);
        AtomicInteger computes = new AtomicInteger();
        AtomicInteger finishedComputes = new AtomicInteger();
        doAnswer(inv -> {
                    if (computes.incrementAndGet() == 1) {
                        firstComputeStarted.countDown();
                        assertThat(releaseFirstCompute.await(10, TimeUnit.SECONDS)).isTrue();
                    }
                    finishedComputes.incrementAndGet();
                    return null;
                })
                .when(service)
                .computeAndPersistForTriage(eq(targetId), anyLong());

        ExecutorService pool = Executors.newFixedThreadPool(21);
        try {
            Future<?> first = pool.submit(() -> recalculator.recalculate(targetId));
            assertThat(firstComputeStarted.await(10, TimeUnit.SECONDS)).isTrue();

            List<Future<?>> burst = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                burst.add(pool.submit(() -> recalculator.recalculate(targetId)));
            }
            // The burst only marks the target dirty and returns while the first recompute runs.
            for (Future<?> f : burst) {
                f.get(10, TimeUnit.SECONDS);
            }
            assertThat(computes.get()).isEqualTo(1);

            releaseFirstCompute.countDown();
            first.get(10, TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
        }

        assertThat(computes.get()).isEqualTo(2);
        assertThat(finishedComputes.get()).isEqualTo(2);
    }

    @Test
    void manyConcurrentRequests_neverComputeOneTargetInParallel_andEndWithARecomputeAfterTheLastRequest() throws Exception {
        AtomicInteger inFlight = new AtomicInteger();
        AtomicInteger maxInFlight = new AtomicInteger();
        AtomicInteger requestsMarked = new AtomicInteger();
        AtomicInteger markedSeenByLastCompute = new AtomicInteger();
        doAnswer(inv -> {
                    int now = inFlight.incrementAndGet();
                    maxInFlight.accumulateAndGet(now, Math::max);
                    markedSeenByLastCompute.set(requestsMarked.get());
                    Thread.sleep(2);
                    inFlight.decrementAndGet();
                    return null;
                })
                .when(service)
                .computeAndPersistForTriage(eq(targetId), anyLong());

        int requests = 200;
        ExecutorService pool = Executors.newFixedThreadPool(32);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int i = 0; i < requests; i++) {
                futures.add(pool.submit(() -> {
                    // Stands in for the request's committed status change, which precedes recalculate().
                    requestsMarked.incrementAndGet();
                    recalculator.recalculate(targetId);
                }));
            }
            for (Future<?> f : futures) {
                f.get(30, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }

        assertThat(maxInFlight.get()).isEqualTo(1);
        // The last recompute began after every request's change: nothing was left uncovered.
        assertThat(markedSeenByLastCompute.get()).isEqualTo(requests);
    }

    @Test
    void differentTargets_areIndependent() {
        UUID other = UUID.randomUUID();

        recalculator.recalculate(targetId);
        recalculator.recalculate(other);

        verify(service).computeAndPersistForTriage(eq(targetId), anyLong());
        verify(service).computeAndPersistForTriage(eq(other), anyLong());
    }
}
