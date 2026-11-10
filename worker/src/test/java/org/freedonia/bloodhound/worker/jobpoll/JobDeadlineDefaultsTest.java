package org.freedonia.bloodhound.worker.jobpoll;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.freedonia.bloodhound.worker.modules.bucketbrute.BucketBruteForceModule;
import org.freedonia.bloodhound.worker.modules.nuclei.NucleiFetcher;
import org.freedonia.bloodhound.worker.modules.portscan.DeepPortScanModule;
import org.freedonia.bloodhound.worker.modules.zap.ZapScanRunner;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.FileSystemResource;

/**
 * Guards the SHIPPED per-job deadline figures - the ones in this module's application.yml -
 * against the two ways they can silently go wrong (see {@link JobDeadlines}' javadoc):
 *
 * <ol>
 *   <li>a module's deadline dropping to or below that module's own internal time budget, which
 *       would fail every legitimately long scan of that type. The budgets are read out of the
 *       module classes by reflection, so raising one (say, nuclei's hard timeout) without
 *       raising the deadline above it fails the build here rather than in production;
 *   <li>central-server's max-run-time backstop not being comfortably longer than the longest
 *       worker deadline, which would have the reaper taking healthy long jobs away from the
 *       worker running them. central-server's application.yml is read straight from the sibling
 *       module's source tree for this - the two files are otherwise connected only by comments.
 * </ol>
 *
 * <p>Deployment-time overrides are outside what a build-time test can see; for those,
 * central-server warns at runtime (JobClaimService#warnIfBackstopTooShort).
 */
class JobDeadlineDefaultsTest {

    /** JobClaimService.MAX_RUN_MARGIN_SECONDS in central-server - the margin its runtime check demands. Mirrored here because this module's tests cannot see central-server's classes. */
    private static final long SERVER_MARGIN_SECONDS = 300;

    private static StandardEnvironment environmentFrom(Path yaml) throws Exception {
        assertThat(Files.exists(yaml)).as("expected to find %s", yaml.toAbsolutePath()).isTrue();
        StandardEnvironment environment = new StandardEnvironment();
        // Only the file's own defaults are under test: drop the real process environment so a
        // WORKER_JOB_DEADLINE_* variable on the build machine cannot change the outcome.
        environment.getPropertySources().remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
        environment.getPropertySources().remove(StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME);
        List<PropertySource<?>> sources = new YamlPropertySourceLoader().load("yaml", new FileSystemResource(yaml));
        sources.forEach(environment.getPropertySources()::addLast);
        return environment;
    }

    private static JobDeadlines shippedDeadlines() throws Exception {
        StandardEnvironment environment = environmentFrom(Path.of("src/main/resources/application.yml"));
        JobDeadlines deadlines = Binder.get(environment)
                .bind("bloodhound.worker.job-deadline", JobDeadlines.class)
                .get();
        deadlines.validate();
        return deadlines;
    }

    private static long staticSeconds(Class<?> owner, String field) throws Exception {
        Field f = owner.getDeclaredField(field);
        f.setAccessible(true);
        Object value = f.get(null);
        return value instanceof Duration duration ? duration.toSeconds() : ((Number) value).longValue();
    }

    @Test
    void shippedFigures_bindAsDocumented() throws Exception {
        JobDeadlines deadlines = shippedDeadlines();

        assertThat(deadlines.getDefaultDeadline()).isEqualTo(Duration.ofMinutes(15));
        assertThat(deadlines.getGrace()).isEqualTo(Duration.ofSeconds(30));
        assertThat(deadlines.forModule("NUCLEI_SCAN")).isEqualTo(Duration.ofMinutes(30));
        assertThat(deadlines.forModule("ZAP_ACTIVE_SCAN")).isEqualTo(Duration.ofMinutes(25));
        assertThat(deadlines.forModule("PORT_SCAN_DEEP")).isEqualTo(Duration.ofMinutes(45));
        assertThat(deadlines.forModule("TYPOSQUAT_MONITOR")).isEqualTo(Duration.ofMinutes(25));
        assertThat(deadlines.forModule("EXPOSURE_CHECKS")).isEqualTo(Duration.ofMinutes(25));
        assertThat(deadlines.forModule("SUBDOMAIN_ENUM")).isEqualTo(Duration.ofMinutes(20));
        assertThat(deadlines.forModule("BUCKET_BRUTE_FORCE")).isEqualTo(Duration.ofMinutes(20));
        // No entry of its own -> the default; lookup is not case-sensitive.
        assertThat(deadlines.forModule("DNS_POSTURE")).isEqualTo(Duration.ofMinutes(15));
        assertThat(deadlines.forModule("nuclei_scan")).isEqualTo(Duration.ofMinutes(30));
        assertThat(deadlines.forModule(null)).isEqualTo(Duration.ofMinutes(15));
    }

    @Test
    void everyDeadline_sitsAboveTheObservedProductionMaximum_forItsModule() throws Exception {
        // 30 days of production scan_job_attempts, longest attempt per module type in seconds -
        // the same table as the comment in application.yml. "Comfortably above" is taken as
        // at least 1.4x: a deadline that fails a scan which has legitimately happened before is
        // the main risk of this whole mechanism.
        Map<String, Integer> observedMaxSeconds = Map.ofEntries(
                Map.entry("NUCLEI_SCAN", 1205),
                Map.entry("ZAP_ACTIVE_SCAN", 723),
                Map.entry("PORT_SCAN_DEEP", 589),
                Map.entry("TYPOSQUAT_MONITOR", 408),
                Map.entry("SUBDOMAIN_ENUM", 302),
                Map.entry("EXPOSURE_CHECKS", 431),
                Map.entry("TLS_ANALYSIS", 106),
                Map.entry("HTTP_HEADERS", 308),
                Map.entry("DOCUMENT_METADATA", 304),
                Map.entry("BUCKET_BRUTE_FORCE", 67),
                Map.entry("PORT_SCAN_LIGHT", 324),
                Map.entry("TECH_FINGERPRINT", 46),
                Map.entry("CT_CHECK", 327),
                Map.entry("GITHUB_SECRET_SEARCH", 5),
                Map.entry("DNS_POSTURE", 11),
                Map.entry("WHOIS", 5));
        JobDeadlines deadlines = shippedDeadlines();

        observedMaxSeconds.forEach((moduleType, observedMax) -> assertThat(deadlines.forModule(moduleType).toSeconds())
                .as("%s deadline vs its observed maximum of %ss", moduleType, observedMax)
                .isGreaterThanOrEqualTo(Math.round(observedMax * 1.4)));
    }

    @Test
    void everyDeadline_isLongerThanItsModulesOwnInternalBudget() throws Exception {
        JobDeadlines deadlines = shippedDeadlines();
        long margin = 120; // the internal budget must be able to fire and be reported first

        long nuclei = staticSeconds(NucleiFetcher.class, "HARD_TIMEOUT_SECONDS")
                + 2 * staticSeconds(NucleiFetcher.class, "REACHABILITY_TOTAL_DEADLINE");
        assertThat(deadlines.forModule("NUCLEI_SCAN").toSeconds()).isGreaterThanOrEqualTo(nuclei + margin);

        long zap = staticSeconds(ZapScanRunner.class, "TOTAL_BUDGET")
                + staticSeconds(ZapScanRunner.class, "ALERTS_FETCH_TIMEOUT")
                + staticSeconds(ZapScanRunner.class, "BODY_ALLOWANCE");
        assertThat(deadlines.forModule("ZAP_ACTIVE_SCAN").toSeconds()).isGreaterThanOrEqualTo(zap + margin);

        long bucketBrute = staticSeconds(BucketBruteForceModule.class, "OVERALL_BUDGET")
                + staticSeconds(BucketBruteForceModule.class, "PER_CHECK_BUDGET");
        assertThat(deadlines.forModule("BUCKET_BRUTE_FORCE").toSeconds()).isGreaterThanOrEqualTo(bucketBrute + margin);

        // naabu runs once per address family; service identification follows.
        long deepPortScan = 2 * staticSeconds(
                Class.forName("org.freedonia.bloodhound.worker.modules.portscan.NaabuFetcher"), "HARD_TIMEOUT_SECONDS");
        assertThat(DeepPortScanModule.class).isNotNull();
        assertThat(deadlines.forModule("PORT_SCAN_DEEP").toSeconds()).isGreaterThanOrEqualTo(deepPortScan + margin);
    }

    @Test
    void centralServersMaxRunTimeBackstop_exceedsTheLongestWorkerDeadline_withMargin() throws Exception {
        JobDeadlines deadlines = shippedDeadlines();
        StandardEnvironment server = environmentFrom(Path.of("../central-server/src/main/resources/application.yml"));
        int maxRunMinutes = server.getRequiredProperty("bloodhound.jobqueue.max-run-minutes", Integer.class);
        int leaseMinutes = server.getRequiredProperty("bloodhound.jobqueue.lease-minutes", Integer.class);

        assertThat(maxRunMinutes * 60L)
                .as("central-server bloodhound.jobqueue.max-run-minutes (%s min) must exceed the longest worker job "
                        + "deadline plus grace (%ss) by at least %ss - see both application.yml files",
                        maxRunMinutes, deadlines.largestDeadlineSeconds(), SERVER_MARGIN_SECONDS)
                .isGreaterThanOrEqualTo(deadlines.largestDeadlineSeconds() + SERVER_MARGIN_SECONDS);
        assertThat(maxRunMinutes).isGreaterThan(leaseMinutes);
    }

    @Test
    void largestDeadline_includesTheGracePeriod() {
        JobDeadlines deadlines = new JobDeadlines(
                Duration.ofMinutes(10), Map.of("PORT_SCAN_DEEP", Duration.ofMinutes(45)), Duration.ofSeconds(30),
                Duration.ofSeconds(45));

        assertThat(deadlines.largestDeadlineSeconds()).isEqualTo(45 * 60 + 30);
    }

    @Test
    void nonPositiveDeadline_failsStartup_ratherThanFailingEveryJob() {
        assertThatThrownBy(() -> new JobDeadlines(
                        Duration.ZERO, Map.of(), Duration.ofSeconds(30), Duration.ofSeconds(45)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("default-deadline");
        assertThatThrownBy(() -> new JobDeadlines(
                        Duration.ofMinutes(15), Map.of("NUCLEI_SCAN", Duration.ofSeconds(-1)), Duration.ofSeconds(30),
                        Duration.ofSeconds(45)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("NUCLEI_SCAN");
    }
}
