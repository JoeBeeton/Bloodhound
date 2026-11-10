package org.freedonia.bloodhound.worker.jobpoll;

import jakarta.annotation.PostConstruct;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * How long one job may run before {@link JobPollingLoop} abandons it - see that class's javadoc
 * for what "abandons" involves. Bound from {@code bloodhound.worker.job-deadline.*} in
 * application.yml, which is where the actual figures and the reasoning behind each one live.
 *
 * <p>Rules for anyone changing a figure (also stated next to the figures themselves):
 * <ol>
 *   <li>A module's deadline must be longer than that module's own internal time budget
 *       (NucleiFetcher.HARD_TIMEOUT_SECONDS, ZapScanRunner.TOTAL_BUDGET,
 *       BucketBruteForceModule.OVERALL_BUDGET, ...). The internal budget is the normal way a long
 *       scan ends, with partial results or a specific error; this deadline is the backstop for
 *       when that mechanism itself is stuck. A deadline shorter than the budget turns every
 *       legitimately long scan into a failure.
 *   <li>central-server's {@code bloodhound.jobqueue.max-run-minutes} must stay longer than the
 *       LARGEST deadline here plus {@code grace} plus a margin. That is the server-side backstop
 *       that reaps a job regardless of heartbeats; if it were shorter than a worker deadline it
 *       would reap legitimately long jobs out from under a healthy worker. {@code
 *       JobDeadlineDefaultsTest} fails the build if the two shipped defaults drift, and
 *       {@link #largestDeadlineSeconds()} is sent with every claim so central-server can warn at
 *       runtime if an operator's override breaks the relationship.
 * </ol>
 */
@ConfigurationProperties("bloodhound.worker.job-deadline")
public class JobDeadlines {

    private static final Logger log = LoggerFactory.getLogger(JobDeadlines.class);

    /** Applies to every module type with no entry of its own in {@link #perModule}. */
    private Duration defaultDeadline = Duration.ofMinutes(15);

    /** Keyed by module type exactly as central-server names it (NUCLEI_SCAN, ZAP_ACTIVE_SCAN, ...). */
    private Map<String, Duration> perModule = new LinkedHashMap<>();

    /**
     * How long an abandoned job's thread gets to actually stop, after being interrupted, before
     * the worker concludes it is stuck in something uninterruptible and exits the process.
     */
    private Duration grace = Duration.ofSeconds(30);

    /**
     * Upper bound on the deadline-failure report to central-server. The RestClient has its own
     * connect/read timeouts (see WorkerApplication); this is the outer bound on the whole call so
     * that nothing about a misbehaving network path can delay the process exit that may follow.
     */
    private Duration reportTimeout = Duration.ofSeconds(45);

    public JobDeadlines() {}

    /** For tests and any non-Spring construction. */
    public JobDeadlines(Duration defaultDeadline, Map<String, Duration> perModule, Duration grace, Duration reportTimeout) {
        this.defaultDeadline = defaultDeadline;
        this.perModule = new LinkedHashMap<>(perModule);
        this.grace = grace;
        this.reportTimeout = reportTimeout;
        validate();
    }

    @PostConstruct
    void validate() {
        requirePositive("default-deadline", defaultDeadline);
        requirePositive("grace", grace);
        requirePositive("report-timeout", reportTimeout);
        Map<String, Duration> normalised = new LinkedHashMap<>();
        perModule.forEach((moduleType, deadline) -> {
            requirePositive("per-module." + moduleType, deadline);
            normalised.put(moduleType.toUpperCase(Locale.ROOT), deadline);
        });
        perModule = normalised;
        log.info(
                "job deadlines: default={} perModule={} grace={} (central-server's bloodhound.jobqueue.max-run-minutes "
                        + "must exceed {} min)",
                defaultDeadline,
                perModule,
                grace,
                (largestDeadlineSeconds() + 59) / 60);
    }

    private static void requirePositive(String name, Duration value) {
        if (value == null || value.isZero() || value.isNegative()) {
            // Failing startup is deliberate: a zero deadline would fail every job the instant it
            // started, and silently substituting a default would hide the misconfiguration.
            throw new IllegalStateException("bloodhound.worker.job-deadline." + name + " must be a positive duration");
        }
    }

    public Duration forModule(String moduleType) {
        if (moduleType == null) {
            return defaultDeadline;
        }
        return perModule.getOrDefault(moduleType.toUpperCase(Locale.ROOT), defaultDeadline);
    }

    /**
     * The longest any job can occupy this worker: the largest configured deadline plus the grace
     * period (during which the job is still, strictly, running). Reported to central-server on
     * every claim - see the class javadoc.
     */
    public long largestDeadlineSeconds() {
        Duration largest = defaultDeadline;
        for (Duration deadline : perModule.values()) {
            if (deadline.compareTo(largest) > 0) {
                largest = deadline;
            }
        }
        return largest.plus(grace).toSeconds();
    }

    public Duration getDefaultDeadline() {
        return defaultDeadline;
    }

    public void setDefaultDeadline(Duration defaultDeadline) {
        this.defaultDeadline = defaultDeadline;
    }

    public Map<String, Duration> getPerModule() {
        return perModule;
    }

    public void setPerModule(Map<String, Duration> perModule) {
        this.perModule = perModule;
    }

    public Duration getGrace() {
        return grace;
    }

    public void setGrace(Duration grace) {
        this.grace = grace;
    }

    public Duration getReportTimeout() {
        return reportTimeout;
    }

    public void setReportTimeout(Duration reportTimeout) {
        this.reportTimeout = reportTimeout;
    }
}
