package org.freedonia.bloodhound.worker.modules.dns;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Which of a DNS_POSTURE run's inputs were actually answered. The NS canary in DnsRecordFetcher
 * catches a resolver that is down outright; this catches the single SERVFAIL or timeout on a later
 * query, which used to be read as "record absent" and became a "missing"/"dangling" finding.
 *
 * @param unknownChecks inputs for which at least one lookup got no answer from any resolver
 * @param unknownLookups the specific lookups behind {@code unknownChecks} ("name TYPE", or the
 *     MTA-STS policy URL with its failure reason) - surfaced in module metadata and the job log
 * @param statuses the single lookup behind each one-lookup check, for finding evidence; absent
 *     for aggregate checks and for records built without a fetch (tests)
 */
public record DnsLookupCoverage(
        Set<DnsCheck> unknownChecks, List<String> unknownLookups, Map<DnsCheck, DnsLookupStatus> statuses) {

    /** Every input answered and nothing recorded - what a DnsRecords built by hand means. */
    public static final DnsLookupCoverage COMPLETE = new DnsLookupCoverage(Set.of(), List.of(), Map.of());

    public DnsLookupCoverage {
        unknownChecks = Set.copyOf(unknownChecks);
        unknownLookups = List.copyOf(unknownLookups);
        statuses = Map.copyOf(statuses);
    }

    public boolean isUnknown(DnsCheck check) {
        return unknownChecks.contains(check);
    }

    /** The evidence of the lookup behind {@code check}, or an empty map when none was recorded. */
    Map<String, Object> evidence(DnsCheck check) {
        DnsLookupStatus status = statuses.get(check);
        return status == null ? Map.of() : status.evidence();
    }

    static Builder builder() {
        return new Builder();
    }

    static final class Builder {
        private final Set<DnsCheck> unknown = EnumSet.noneOf(DnsCheck.class);
        private final List<String> unknownLookups = new ArrayList<>();
        private final Map<DnsCheck, DnsLookupStatus> statuses = new EnumMap<>(DnsCheck.class);

        /** Records the one lookup behind {@code check}; marks the check UNKNOWN if it went unanswered. */
        Builder record(DnsCheck check, DnsLookupStatus status) {
            statuses.put(check, status);
            if (!status.answered()) {
                unknown(check, status.describe());
            }
            return this;
        }

        /** Marks {@code check} UNKNOWN because of {@code lookup} (one of possibly several behind it). */
        Builder unknown(DnsCheck check, String lookup) {
            unknown.add(check);
            unknownLookups.add(lookup);
            return this;
        }

        DnsLookupCoverage build() {
            return new DnsLookupCoverage(unknown, unknownLookups, statuses);
        }
    }
}
