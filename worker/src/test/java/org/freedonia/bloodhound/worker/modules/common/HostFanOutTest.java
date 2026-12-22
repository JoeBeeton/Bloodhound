package org.freedonia.bloodhound.worker.modules.common;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.freedonia.bloodhound.common.findings.Category;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.findings.Severity;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.junit.jupiter.api.Test;

class HostFanOutTest {

    private static RawFinding fakeFinding(String hostname) {
        return new RawFinding("FAKE_RULE", Severity.INFO, Category.HEADERS, "title", "description", hostname, Map.of());
    }

    @Test
    void allHostsReachable_returnsFindingsFromEveryHost() throws Exception {
        HostFanOut.Result result = HostFanOut.run(
                "root.example.com",
                List.of("a.example.com", "b.example.com"),
                40,
                4,
                5,
                hostname -> List.of(fakeFinding(hostname)));

        assertThat(result.hostsCovered()).containsExactlyInAnyOrder("root.example.com", "a.example.com", "b.example.com");
        assertThat(result.findings()).extracting(RawFinding::affectedAsset)
                .containsExactlyInAnyOrder("root.example.com", "a.example.com", "b.example.com");
        assertThat(result.hostsAttempted()).isEqualTo(3);
    }

    @Test
    void rootUnreachableButSubdomainsReachable_succeedsWithPartialCoverage() throws Exception {
        // The real-world case this whole change exists for: an apex with no
        // A/AAAA record at all, while its subdomains resolve fine.
        HostFanOut.Result result = HostFanOut.run(
                "root.example.com",
                List.of("a.example.com", "b.example.com"),
                40,
                4,
                5,
                hostname -> {
                    if (hostname.equals("root.example.com")) {
                        throw new RuntimeException("could not resolve host");
                    }
                    return List.of(fakeFinding(hostname));
                });

        assertThat(result.hostsCovered()).containsExactlyInAnyOrder("a.example.com", "b.example.com");
        assertThat(result.findings()).extracting(RawFinding::affectedAsset)
                .containsExactlyInAnyOrder("a.example.com", "b.example.com");
    }

    @Test
    void someSubdomainsUnreachable_skipsThemAndUsesTheRest() throws Exception {
        HostFanOut.Result result = HostFanOut.run(
                "root.example.com",
                List.of("a.example.com", "b.example.com", "c.example.com"),
                40,
                4,
                5,
                hostname -> {
                    if (hostname.equals("b.example.com")) {
                        throw new RuntimeException("connection refused");
                    }
                    return List.of(fakeFinding(hostname));
                });

        assertThat(result.hostsCovered())
                .containsExactlyInAnyOrder("root.example.com", "a.example.com", "c.example.com")
                .doesNotContain("b.example.com");
    }

    @Test
    void everyHostUnreachable_throws() {
        assertThatThrownBy(() -> HostFanOut.run(
                        "root.example.com",
                        List.of("a.example.com", "b.example.com"),
                        40,
                        4,
                        5,
                        hostname -> {
                            throw new RuntimeException("could not resolve host");
                        }))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("root.example.com")
                .hasMessageContaining("2");
    }

    @Test
    void noSubdomains_stillScansRootAlone() throws Exception {
        HostFanOut.Result result =
                HostFanOut.run("root.example.com", List.of(), 40, 4, 5, hostname -> List.of(fakeFinding(hostname)));
        assertThat(result.hostsCovered()).containsExactly("root.example.com");
    }

    @Test
    void subdomainCountExceedsCap_onlyFirstCapAreAttempted() throws Exception {
        List<String> manySubdomains =
                List.of("a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com");
        HostFanOut.Result result = HostFanOut.run(
                "root.example.com", manySubdomains, 2, 4, 5, hostname -> List.of(fakeFinding(hostname)));

        // root + first 2 subdomains = 3 total, regardless of 5 being known
        assertThat(result.hostsAttempted()).isEqualTo(3);
    }

    @Test
    void perHostTimeout_treatsHangingHostAsFailedNotWholeRun() throws Exception {
        HostFanOut.Result result = HostFanOut.run(
                "root.example.com",
                List.of("slow.example.com"),
                40,
                4,
                1, // 1 second timeout
                hostname -> {
                    if (hostname.equals("slow.example.com")) {
                        Thread.sleep(5000);
                    }
                    return List.of(fakeFinding(hostname));
                });

        assertThat(result.hostsCovered()).containsExactly("root.example.com");
    }

    @Test
    void concurrentExecution_isThreadSafeAcrossHosts() throws Exception {
        Set<String> observedHosts = ConcurrentHashMap.newKeySet();
        List<String> subdomains = List.of("a.example.com", "b.example.com", "c.example.com", "d.example.com");
        HostFanOut.Result result = HostFanOut.run(
                "root.example.com",
                subdomains,
                40,
                4,
                5,
                hostname -> {
                    observedHosts.add(hostname);
                    return List.of(fakeFinding(hostname));
                });
        assertThat(observedHosts).hasSize(5);
        assertThat(result.hostsCovered()).hasSize(5);
    }

    // --- runPerHost: same semantics as run(), but one arbitrary value per
    // host instead of a flattened findings list (used by FingerprintModule,
    // which needs each host's own technology/hosting-provider record kept
    // separate rather than merged together). ---

    @Test
    void runPerHost_allReachable_returnsOneValuePerHost() throws Exception {
        HostFanOut.ValueResult<String> result = HostFanOut.runPerHost(
                "root.example.com",
                List.of("a.example.com", "b.example.com"),
                40,
                4,
                5,
                hostname -> "fingerprint-of-" + hostname);

        assertThat(result.hostsCovered()).containsExactlyInAnyOrder("root.example.com", "a.example.com", "b.example.com");
        assertThat(result.perHostResults())
                .containsExactlyInAnyOrder(
                        "fingerprint-of-root.example.com",
                        "fingerprint-of-a.example.com",
                        "fingerprint-of-b.example.com");
    }

    @Test
    void runPerHost_rootUnreachableButSubdomainsReachable_succeedsWithPartialCoverage() throws Exception {
        // The exact bug this method was added to fix: TECH_FINGERPRINT used
        // to fail its whole job whenever the apex had no A/AAAA record, even
        // when several of its subdomains resolved fine and could have been
        // fingerprinted successfully.
        HostFanOut.ValueResult<String> result = HostFanOut.runPerHost(
                "root.example.com",
                List.of("a.example.com", "b.example.com"),
                40,
                4,
                5,
                hostname -> {
                    if (hostname.equals("root.example.com")) {
                        throw new RuntimeException("could not resolve host");
                    }
                    return "fingerprint-of-" + hostname;
                });

        assertThat(result.hostsCovered()).containsExactlyInAnyOrder("a.example.com", "b.example.com");
        assertThat(result.perHostResults())
                .containsExactlyInAnyOrder("fingerprint-of-a.example.com", "fingerprint-of-b.example.com");
    }

    @Test
    void runPerHost_everyHostUnreachable_throws() {
        assertThatThrownBy(() -> HostFanOut.runPerHost(
                        "root.example.com",
                        List.of("a.example.com", "b.example.com"),
                        40,
                        4,
                        5,
                        hostname -> {
                            throw new RuntimeException("could not resolve host");
                        }))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("root.example.com")
                .hasMessageContaining("2");
    }

    @Test
    void interruptingTheWaitingThread_endsTheFanOut_insteadOfBeingSwallowedAsOneHostsFailure() throws Exception {
        // The worker's per-job deadline cancels a job by interrupting the thread that is running
        // module.execute() - for every fan-out module, this thread. The interrupt used to land in
        // the same catch that handles one host's failure: it was logged as "scan of host
        // skipped", cleared, and the loop went on to wait for the next host, so an abandoned job
        // ran on through all its remaining hosts. Five hosts each hanging for 30s here would
        // take the old code up to 150s (5s per-host timeout aside); it must now stop at once,
        // with the interrupt flag still set and the host tasks themselves interrupted.
        java.util.concurrent.CountDownLatch tasksStarted = new java.util.concurrent.CountDownLatch(2);
        java.util.concurrent.CountDownLatch tasksInterrupted = new java.util.concurrent.CountDownLatch(2);
        java.util.concurrent.atomic.AtomicReference<Throwable> thrown = new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicBoolean interruptFlagKept = new java.util.concurrent.atomic.AtomicBoolean();
        Thread jobThread = new Thread(() -> {
            try {
                HostFanOut.run(
                        "root.example.com",
                        List.of("a.example.com", "b.example.com", "c.example.com", "d.example.com"),
                        40,
                        2,
                        30,
                        hostname -> {
                            tasksStarted.countDown();
                            try {
                                Thread.sleep(30_000);
                            } catch (InterruptedException e) {
                                tasksInterrupted.countDown();
                                throw e;
                            }
                            return List.of(fakeFinding(hostname));
                        });
            } catch (Throwable t) {
                thrown.set(t);
            } finally {
                interruptFlagKept.set(Thread.currentThread().isInterrupted());
            }
        });
        jobThread.start();
        assertThat(tasksStarted.await(5, java.util.concurrent.TimeUnit.SECONDS)).isTrue();

        long start = System.nanoTime();
        jobThread.interrupt();
        jobThread.join(5_000);

        assertThat(jobThread.isAlive()).as("fan-out still running after its thread was interrupted").isFalse();
        assertThat((System.nanoTime() - start) / 1_000_000).isLessThan(2_000);
        assertThat(thrown.get()).isInstanceOf(ScanModuleException.class).hasMessageContaining("interrupted");
        assertThat(interruptFlagKept).isTrue();
        // pool.shutdownNow() in the finally interrupts the host tasks that were mid-flight, but does
        // not wait for them: they may still be on their way to the catch block when run() returns.
        assertThat(tasksInterrupted.await(5, java.util.concurrent.TimeUnit.SECONDS))
                .as("both in-flight host tasks interrupted").isTrue();
    }

    @Test
    void runPerHost_interruptingTheWaitingThread_endsTheFanOutToo() throws Exception {
        java.util.concurrent.CountDownLatch started = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicReference<Throwable> thrown = new java.util.concurrent.atomic.AtomicReference<>();
        Thread jobThread = new Thread(() -> {
            try {
                HostFanOut.runPerHost("root.example.com", List.of("a.example.com"), 40, 2, 30, hostname -> {
                    started.countDown();
                    Thread.sleep(30_000);
                    return hostname;
                });
            } catch (Throwable t) {
                thrown.set(t);
            }
        });
        jobThread.start();
        assertThat(started.await(5, java.util.concurrent.TimeUnit.SECONDS)).isTrue();

        jobThread.interrupt();
        jobThread.join(5_000);

        assertThat(jobThread.isAlive()).isFalse();
        assertThat(thrown.get()).isInstanceOf(ScanModuleException.class).hasMessageContaining("interrupted");
    }
}
