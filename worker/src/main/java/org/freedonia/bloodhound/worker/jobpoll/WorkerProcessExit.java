package org.freedonia.bloodhound.worker.jobpoll;

/**
 * Ends this worker process. An interface only so {@link JobPollingLoop}'s tests can prove the
 * exit path is taken without killing the test JVM - production has exactly one implementation,
 * {@link HaltingWorkerProcessExit}.
 */
@FunctionalInterface
public interface WorkerProcessExit {

    /**
     * The exit status of a worker that killed itself because an abandoned job's thread would not
     * stop. Distinct from everything else a worker container can exit with (0 clean, 1 Spring
     * startup failure, 137 OOM-kill/SIGKILL, 143 SIGTERM) so that
     * {@code docker inspect --format '{{.State.ExitCode}}'} and the container's restart history
     * answer "was that a stuck job?" without reading logs. 70 is sysexits.h's EX_SOFTWARE.
     */
    int STUCK_JOB_EXIT_CODE = 70;

    /** Does not return in production. Implementations used in tests do, so callers must not rely on it. */
    void exit(int status, String reason);
}
