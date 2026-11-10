package org.freedonia.bloodhound.worker.jobpoll;

import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * {@code System.exit}, with {@code Runtime.halt} behind it.
 *
 * <p>Why a worker ever exits on purpose: Java cannot kill a thread. A job abandoned at its
 * deadline (see {@link JobPollingLoop}) whose thread ignores interruption - a regex that has gone
 * quadratic, a blocking read on a classic socket, a native call - keeps running, and with it the
 * CPU, the sockets and the scan traffic it is producing. The only thing that reliably stops it is
 * ending the process. Docker's {@code restart: unless-stopped} (docker-compose.yml, all three
 * worker services) then starts a clean worker within seconds; java is PID 1 in the worker image,
 * so the exit also takes every scan subprocess (nuclei, naabu, zgrab2, subfinder, katana) with it
 * rather than orphaning them.
 *
 * <p>Why not just {@code System.exit}: it runs shutdown hooks and waits for them, and Spring
 * Boot registers one that closes the application context (stops the embedded web server, shuts
 * the scheduler down, destroys beans). That is the polite path and normally takes well under a
 * second, but nothing guarantees it terminates - and the premise of being here is that this
 * process already contains a thread that will not stop. So a daemon thread is armed first that
 * calls {@code Runtime.halt} (no hooks, no finalisation, cannot be blocked) if the JVM is still
 * alive after {@link #HOOK_BUDGET}.
 *
 * <p>The caller has already reported the job's failure to central-server before calling this
 * (JobPollingLoop's deadline sequence does it first, deliberately), so nothing of value is lost
 * by halting: with the default capacity of 1 there is no other job in this process.
 */
@Component
public class HaltingWorkerProcessExit implements WorkerProcessExit {

    private static final Logger log = LoggerFactory.getLogger(HaltingWorkerProcessExit.class);

    /** How long shutdown hooks get before the process is halted out from under them. */
    static final Duration HOOK_BUDGET = Duration.ofSeconds(10);

    private final Duration hookBudget;

    public HaltingWorkerProcessExit() {
        this(HOOK_BUDGET);
    }

    /** For HaltingWorkerProcessExitTest, which exercises the real exit in a child JVM and has no reason to wait ten seconds for it. */
    HaltingWorkerProcessExit(Duration hookBudget) {
        this.hookBudget = hookBudget;
    }

    @Override
    public void exit(int status, String reason) {
        log.error("worker process exiting with status {}: {}", status, reason);
        Thread haltFallback = new Thread(
                () -> {
                    long deadline = System.nanoTime() + hookBudget.toNanos();
                    // A loop, not a single sleep: Spring's shutdown interrupts threads freely,
                    // and an interrupt must not turn the budget into an immediate halt.
                    while (true) {
                        long remainingMillis = (deadline - System.nanoTime()) / 1_000_000;
                        if (remainingMillis <= 0) {
                            break;
                        }
                        try {
                            Thread.sleep(remainingMillis);
                        } catch (InterruptedException ignored) {
                            // keep waiting out the budget
                        }
                    }
                    // stderr directly: the logging system may already have been stopped by the
                    // very shutdown hooks this is giving up on.
                    System.err.println("shutdown hooks did not finish within " + hookBudget.toMillis()
                            + "ms of System.exit(" + status + ") - halting the JVM");
                    Runtime.getRuntime().halt(status);
                },
                "worker-exit-halt-fallback");
        haltFallback.setDaemon(true);
        haltFallback.start();
        System.exit(status);
    }
}
