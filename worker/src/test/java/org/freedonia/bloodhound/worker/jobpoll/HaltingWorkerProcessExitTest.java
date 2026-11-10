package org.freedonia.bloodhound.worker.jobpoll;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * The real process exit, in a real (child) JVM - the one part of the per-job deadline that the
 * injectable {@link WorkerProcessExit} seam keeps OUT of JobPollingLoopDeadlineTest. Each case
 * starts {@link ExitProbe} as a separate java process set up to resist exiting in a particular
 * way, has it call {@link HaltingWorkerProcessExit#exit}, and checks that the process ends, with
 * the stuck-job status, in bounded time.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class HaltingWorkerProcessExitTest {

    private static Process startProbe(String mode) throws Exception {
        String java = System.getProperty("java.home") + File.separator + "bin" + File.separator + "java";
        return new ProcessBuilder(java, "-cp", System.getProperty("java.class.path"), ExitProbe.class.getName(), mode)
                .redirectErrorStream(true)
                .start();
    }

    private static String outputOf(Process process) throws Exception {
        return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    @Test
    void exits_withTheStuckJobStatus_evenWithAThreadThatIgnoresInterruptsStillRunning() throws Exception {
        // The situation the exit exists for: a non-daemon thread spinning in something that
        // never checks for interruption. Without System.exit this JVM would never end.
        Process probe = startProbe("stuck-thread");

        assertThat(probe.waitFor(30, TimeUnit.SECONDS)).as("process ended").isTrue();
        assertThat(probe.exitValue()).as(outputOf(probe)).isEqualTo(WorkerProcessExit.STUCK_JOB_EXIT_CODE);
    }

    @Test
    void shutdownHookThatNeverReturns_cannotKeepTheProcessAlive_haltTakesOver() throws Exception {
        // System.exit waits for shutdown hooks. This one blocks forever, standing in for an
        // application-context close that cannot complete; the halt fallback must end the
        // process anyway, still with the stuck-job status.
        long start = System.nanoTime();
        Process probe = startProbe("hanging-hook");

        assertThat(probe.waitFor(30, TimeUnit.SECONDS)).as("process ended despite a hanging shutdown hook").isTrue();
        String output = outputOf(probe);
        assertThat(probe.exitValue()).as(output).isEqualTo(WorkerProcessExit.STUCK_JOB_EXIT_CODE);
        assertThat(output).contains("halting the JVM");
        assertThat((System.nanoTime() - start) / 1_000_000).isGreaterThanOrEqualTo(ExitProbe.HOOK_BUDGET.toMillis());
    }

    @Test
    void wellBehavedShutdownHooks_getToRun_beforeTheProcessEnds() throws Exception {
        Process probe = startProbe("polite-hook");

        assertThat(probe.waitFor(30, TimeUnit.SECONDS)).isTrue();
        String output = outputOf(probe);
        assertThat(probe.exitValue()).as(output).isEqualTo(WorkerProcessExit.STUCK_JOB_EXIT_CODE);
        assertThat(output).contains("polite hook ran").doesNotContain("halting the JVM");
    }

    /** Entry point of the child JVM. Public and static so it can be launched by class name. */
    public static final class ExitProbe {

        static final Duration HOOK_BUDGET = Duration.ofMillis(700);

        public static void main(String[] args) {
            switch (args[0]) {
                case "stuck-thread" -> {
                    Thread stuck = new Thread(() -> {
                        while (true) {
                            try {
                                Thread.sleep(60_000);
                            } catch (InterruptedException ignored) {
                                // exactly the behaviour that makes a thread unkillable
                            }
                        }
                    });
                    stuck.setDaemon(false);
                    stuck.start();
                }
                case "hanging-hook" -> Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                    while (true) {
                        try {
                            Thread.sleep(60_000);
                        } catch (InterruptedException ignored) {
                            // never finishes
                        }
                    }
                }));
                case "polite-hook" -> Runtime.getRuntime()
                        .addShutdownHook(new Thread(() -> System.out.println("polite hook ran")));
                default -> throw new IllegalArgumentException(args[0]);
            }
            new HaltingWorkerProcessExit(HOOK_BUDGET).exit(WorkerProcessExit.STUCK_JOB_EXIT_CODE, "probe: " + args[0]);
            // Not reached: exit() does not return in a real JVM. If it ever did, this status
            // would give the test away.
            Runtime.getRuntime().halt(3);
        }
    }
}
