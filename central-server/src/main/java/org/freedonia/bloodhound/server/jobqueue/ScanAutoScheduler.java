package org.freedonia.bloodhound.server.jobqueue;

import org.freedonia.bloodhound.server.target.Target;
import org.freedonia.bloodhound.server.target.TargetRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * Reads each active target's next_scan_at/scan_cadence_seconds and enqueues a
 * scan when it's due (Tier 1, or a deep scan for AUTHORIZED targets - see below) - the piece that was missing before: targets
 * carried a cadence column since Milestone 2, but nothing ever consulted it,
 * so scanning only ever happened via the manual "Scan now" button. Confirmed
 * by reading the code (no prior @Scheduled task read next_scan_at) before
 * building this, not assumed.
 *
 * <p>AUTHORIZED targets get a full deep scan (Tier 1 + Tier 2, via
 * {@link ScanRunService#createDeepScan(UUID, String, UUID)}) instead of a Tier 1 scan, at most once
 * per {@code bloodhound.scheduler.deep-scan-min-interval} (default 20h, so a daily cadence gives a
 * daily deep scan and a shorter cadence can't turn into back-to-back multi-hour deep scans - the
 * runs in between are Tier 1). Deep scans used to be manual-only, on the reasoning that
 * authorization meant "you may run this", not "run this automatically"; the product owner
 * reversed that on 2026-12-02 after the deep-scan findings on authorized targets had gone three
 * weeks without a rescan - the exposure, takeover and ZAP/nuclei checks only run in Tier 2, so a
 * manual-only trigger meant they effectively never ran. UNAUTHORIZED targets (competitors,
 * watchlist) still only ever get Tier 1: the authorization check below is the same one
 * TargetController#deepScanNow applies, read from the target row at sweep time, so revoking
 * authorization stops the next day's deep scan.
 *
 * <p>Poll interval defaults to 5 minutes - frequent enough that a daily
 * cadence fires within 5 minutes of its target time, cheap enough (one query
 * plus a handful of inserts, no network calls) to run that often. A target
 * already mid-run is skipped this cycle rather than double-enqueued; it'll be
 * picked up the following cycle if it's still overdue once free.
 */
@Component
public class ScanAutoScheduler {

    private static final Logger log = LoggerFactory.getLogger(ScanAutoScheduler.class);

    private final TargetRepository targetRepository;
    private final ScanRunRepository scanRunRepository;
    private final ScanRunService scanRunService;
    private final Duration deepScanMinInterval;

    public ScanAutoScheduler(
            TargetRepository targetRepository,
            ScanRunRepository scanRunRepository,
            ScanRunService scanRunService,
            @Value("${bloodhound.scheduler.deep-scan-min-interval:PT20H}") Duration deepScanMinInterval) {
        this.targetRepository = targetRepository;
        this.scanRunRepository = scanRunRepository;
        this.scanRunService = scanRunService;
        this.deepScanMinInterval = deepScanMinInterval;
    }

    @Scheduled(fixedDelayString = "${bloodhound.scheduler.interval-ms:300000}")
    public void sweep() {
        var due = targetRepository.findDueForScan();
        if (due.isEmpty()) {
            return;
        }
        log.info("scan auto-scheduler: {} target(s) due", due.size());
        for (Target target : due) {
            if (scanRunRepository.existsRunningForTarget(target.id())) {
                log.debug("scan auto-scheduler: skipping {} - a run is already in flight", target.hostname());
                continue;
            }
            boolean deep = deepScanDue(target);
            if (deep) {
                scanRunService.createDeepScan(target.id(), "SCHEDULED", null);
            } else {
                scanRunService.createTriggeredScan(target.id(), "SCHEDULED");
            }
            Instant next = Instant.now().plus(Duration.ofSeconds(target.scanCadenceSeconds()));
            targetRepository.touchNextScanAt(target.id(), next);
            log.info("scan auto-scheduler: triggered scheduled {} scan for {}, next at {}",
                    deep ? "deep" : "regular", target.hostname(), next);
        }
    }

    private boolean deepScanDue(Target target) {
        if (!"AUTHORIZED".equals(target.authorizationStatus())) {
            return false;
        }
        return scanRunRepository
                .findLastStartedAtWithModule(target.id(), ScanRunService.allTier2ModuleTypes())
                .map(last -> !last.plus(deepScanMinInterval).isAfter(Instant.now()))
                .orElse(true);
    }
}
