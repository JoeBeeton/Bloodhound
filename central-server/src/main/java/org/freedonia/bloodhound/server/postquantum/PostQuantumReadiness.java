package org.freedonia.bloodhound.server.postquantum;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;

/**
 * The readiness numbers shared by the per-target view and the Compare page, so the two can never
 * disagree about what "ready" means.
 */
public final class PostQuantumReadiness {

    /**
     * Only hosts checked within this window count. Tier 1 scans rotate through a capped batch of
     * subdomains, so a target's rows have different ages; past two weeks a host's row no longer
     * reliably reflects what it serves.
     */
    public static final Duration WINDOW = Duration.ofDays(14);

    private PostQuantumReadiness() {}

    public static Instant cutoff(Instant now) {
        return now.minus(WINDOW);
    }

    /** Host counts per status, in the window. */
    public record Counts(int supported, int notSupported, int noTls13, int unknown) {

        public static Counts from(Map<String, Integer> byStatus) {
            return new Counts(
                    byStatus.getOrDefault("SUPPORTED", 0),
                    byStatus.getOrDefault("NOT_SUPPORTED", 0),
                    byStatus.getOrDefault("NO_TLS13", 0),
                    byStatus.getOrDefault("UNKNOWN", 0));
        }

        public int total() {
            return supported + notSupported + noTls13 + unknown;
        }

        /**
         * SUPPORTED / (SUPPORTED + NOT_SUPPORTED + NO_TLS13) as a whole percentage, or null when
         * no host was assessed. UNKNOWN is left out: an inconclusive probe says nothing either way.
         */
        public Integer readinessPercent() {
            int assessed = supported + notSupported + noTls13;
            if (assessed == 0) {
                return null;
            }
            return (int) Math.round(100.0 * supported / assessed);
        }
    }
}
