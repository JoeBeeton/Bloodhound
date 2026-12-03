package org.freedonia.bloodhound.worker.modules.subdomain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Covers the process-lifecycle/watchdog half of the fix (see the class's own javadoc) with a real
 * subprocess, not a mock - a genuine {@code sh} process that trickles output forever without ever
 * exiting is the exact shape a hung/misbehaving CLI tool would produce, and the case the pre-fix
 * code would have blocked on forever reading stdout before its own hard-timeout check ever ran.
 * No real subfinder/naabu binary needed to exercise this - it's pure process-lifecycle plumbing,
 * identical regardless of which command is actually run.
 */
class ExternalCliSubdomainSourceTest {

    private static final class HangingSource extends ExternalCliSubdomainSource {
        @Override
        protected List<String> command(String rootDomain) {
            return List.of("sh", "-c", "while true; do printf x; sleep 2; done");
        }

        @Override
        protected List<String> parseOutput(String stdout, String rootDomain) {
            return List.of(stdout); // not the point of this test - just needs to not throw
        }

        @Override
        public String sourceName() {
            return "HANGING_TEST_SOURCE";
        }
    }

    @Test
    void hangingProcess_isForceKilledWithinTheHardTimeout_ratherThanHangingForever() {
        long start = System.currentTimeMillis();

        // The timeout is a failure, not "this source found nothing": SubdomainEnumModule names
        // the source as failed so its hostnames don't silently drop out of the run.
        assertThatThrownBy(() -> new HangingSource().discover("example.com"))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("timed out");

        long elapsedMs = System.currentTimeMillis() - start;
        // Comfortably above the class's own 75s HARD_TIMEOUT_SECONDS for scheduling/CI jitter,
        // nowhere near "hangs forever" - before the fix, this test would never have completed.
        assertThat(elapsedMs).isLessThan(90_000);
    }

    private static final class UnsafeToScanSource extends ExternalCliSubdomainSource {
        @Override
        protected boolean isUnsafeToScan(String rootDomain) {
            return true;
        }

        @Override
        protected List<String> command(String rootDomain) {
            throw new AssertionError("must not be called once isUnsafeToScan has refused this domain");
        }

        @Override
        protected List<String> parseOutput(String stdout, String rootDomain) {
            throw new AssertionError("must not be called - no process was ever started");
        }

        @Override
        public String sourceName() {
            return "UNSAFE_TEST_SOURCE";
        }
    }

    private static final class MissingBinarySource extends ExternalCliSubdomainSource {
        @Override
        protected List<String> command(String rootDomain) {
            return List.of("/nonexistent/bloodhound-test-binary-that-does-not-exist");
        }

        @Override
        protected List<String> parseOutput(String stdout, String rootDomain) {
            throw new AssertionError("must not be called - the process never started");
        }

        @Override
        public String sourceName() {
            return "MISSING_TEST_SOURCE";
        }
    }

    private static final class FailingExitSource extends ExternalCliSubdomainSource {
        @Override
        protected List<String> command(String rootDomain) {
            return List.of("sh", "-c", "exit 3");
        }

        @Override
        protected List<String> parseOutput(String stdout, String rootDomain) {
            throw new AssertionError("must not be called - the tool failed with no output");
        }

        @Override
        public String sourceName() {
            return "FAILING_TEST_SOURCE";
        }
    }

    @Test
    void missingBinary_isAFailureNotAnEmptyResult() {
        assertThatThrownBy(() -> new MissingBinarySource().discover("example.com")).isInstanceOf(IOException.class);
    }

    @Test
    void nonZeroExitWithNoOutput_isAFailureNotAnEmptyResult() {
        assertThatThrownBy(() -> new FailingExitSource().discover("example.com"))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("exited 3");
    }

    @Test
    void isUnsafeToScan_shortCircuitsBeforeBuildingOrRunningTheCommand() throws Exception {
        List<String> result = new UnsafeToScanSource().discover("example.com");

        assertThat(result).isEmpty();
    }

    @Test
    void defaultIsUnsafeToScan_isFalse_forSourcesThatDoNotOverrideIt() {
        // Subfinder (passive/API-backed) never dials rootDomain itself - this is the default every
        // such source gets for free, exercised directly against the base class's own no-op
        // (HangingSource doesn't override isUnsafeToScan, same as the real SubfinderCliSource).
        assertThat(new HangingSource().isUnsafeToScan("example.com")).isFalse();
    }
}
