package org.freedonia.bloodhound.worker.modules.dns;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The two SPF checks that follow {@code include:}/{@code redirect=} into OTHER domains' TXT
 * records - split out of {@link DnsRecordFetcher} so they can be driven by a fake resolver in
 * tests, and so the budgets that bound them sit in one place.
 *
 * <p>Why the budgets exist: a security review found the recursive walk limited only its DEPTH
 * (10) and skipped names it had already visited. Nothing limited how many includes it followed
 * in total. A TXT record can carry thousands of distinct {@code include:} names, each pointing
 * at a record with thousands more; depth 10 over a fan-out of even 100 is 10^20 lookups. Every
 * record in that tree is published by the scanned domain's owner (or whoever they include), and
 * DNS_POSTURE runs against every tracked domain including competitor/watchlist ones nobody
 * authorized, so one TXT record was enough to keep a worker's job thread issuing DNS queries
 * effectively forever - each query with its own multi-second worst case
 * ({@link org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup} tries two resolvers,
 * 4 seconds each). The dangling-include check had the same shape, one query per include.
 *
 * <p>The budgets cost nothing on real input. RFC 7208 4.6.4 caps a valid evaluation at 10
 * lookups in total, so a record that needs more than a handful of TXT queries to walk is already
 * broken, and the finding that says so does not get more true by counting further.
 */
final class SpfWalker {

    private static final Logger log = LoggerFactory.getLogger(SpfWalker.class);

    /**
     * One name's TXT records as joined string values, plus whether any resolver actually answered.
     * An unanswered lookup is never read as "this name publishes no SPF" - see
     * {@link #checkIncludes} and {@link Result#incomplete()}.
     */
    record TxtAnswer(List<String> values, boolean answered) {
        static final TxtAnswer FAILED = new TxtAnswer(List.of(), false);

        static TxtAnswer of(List<String> values) {
            return new TxtAnswer(values, true);
        }
    }

    /** Resolves a name's TXT records - {@code DnsRecordFetcher#queryTxt} in production. */
    @FunctionalInterface
    interface TxtLookup {
        TxtAnswer txt(String name);
    }

    /**
     * RFC 7208 7: a domain-spec containing a macro ({@code %{i}}, {@code %{ir}.%{v}._spf...}) is
     * expanded per message, from the sending IP, the envelope sender and so on. Statically there
     * is no name to look up - querying the literal text asks for a name that cannot exist, which
     * is how {@code include:%{ir}.%{v}.%{d}.spf.example.net} came to be reported as a HIGH dangling
     * include.
     */
    static boolean containsMacro(String domainSpec) {
        return domainSpec.contains("%{");
    }

    /**
     * Most TXT queries one walk will issue, across the whole include/redirect tree. Five times
     * the RFC's limit of 10 lookups: generous enough that the count reported for any record a
     * human would recognise as merely "too many includes" is still exact, small enough that the
     * worst case is under a minute of sequential DNS even when every answer is slow.
     */
    static final int MAX_WALK_QUERIES = 50;

    /**
     * Wall-clock limit for one walk, checked before each query. {@link #MAX_WALK_QUERIES} bounds
     * the count; this bounds the case where each of those queries is individually slow - an
     * attacker's authoritative servers answering every include just inside the resolver timeout
     * would otherwise still be 50 x 8 seconds.
     */
    static final Duration MAX_WALK_TIME = Duration.ofSeconds(60);

    /** Defensive recursion cap for a malicious/circular include chain - RFC 7208's own limit is 10 total lookups, so a legitimate chain never approaches this depth; it exists purely to guarantee termination. */
    private static final int MAX_RECURSION_DEPTH = 10;

    /**
     * Most {@code include:} mechanisms {@link #findDanglingIncludes} will check per target (one
     * TXT query each). A record valid under RFC 7208 has at most 10; the first 20 of a record
     * with more are checked and the rest skipped - that record is already reported as over the
     * lookup limit, which is the finding that matters for it.
     */
    static final int MAX_DANGLING_INCLUDE_CHECKS = 20;

    private SpfWalker() {}

    /**
     * @param lookupCount total RFC 7208 4.6.4 "lookup" mechanisms seen across the chain
     * @param usesPtrMechanism whether any of them was the deprecated ptr mechanism (RFC 7208 5.5:
     *     "SHOULD NOT be used" - slow, unreliable, and some validators treat its mere presence as
     *     an automatic fail)
     * @param truncated the walk stopped at a budget before visiting the whole tree, so {@code
     *     lookupCount} is a LOWER BOUND on the real figure, not the figure itself
     * @param incomplete at least one TXT lookup in the tree went unanswered, so the subtree behind
     *     it was not counted: {@code lookupCount} is again only a lower bound, and a "no ptr" or
     *     "within the limit" conclusion cannot be drawn. Kept apart from {@code truncated}, which
     *     is a finding in its own right (the tree is too big), whereas this is a measurement gap.
     */
    record Result(int lookupCount, boolean usesPtrMechanism, boolean truncated, boolean incomplete) {
        Result(int lookupCount, boolean usesPtrMechanism, boolean truncated) {
            this(lookupCount, usesPtrMechanism, truncated, false);
        }
    }

    /**
     * @param dangling include targets that definitively publish no SPF record
     * @param unknown include targets whose TXT lookup got no answer - neither dangling nor fine
     */
    record IncludeCheck(List<String> dangling, List<String> unknown) {}

    /** Mutable state for one walk: what has been visited and how much budget is left. */
    private static final class Walk {
        final TxtLookup lookup;
        final LongSupplier nanoClock;
        final long deadlineNanos;
        final Set<String> visited = new HashSet<>();
        int queriesLeft = MAX_WALK_QUERIES;
        int lookupCount;
        boolean usesPtr;
        boolean truncated;
        boolean incomplete;

        Walk(TxtLookup lookup, LongSupplier nanoClock) {
            this.lookup = lookup;
            this.nanoClock = nanoClock;
            this.deadlineNanos = nanoClock.getAsLong() + MAX_WALK_TIME.toNanos();
        }

        /** Spends one query from the budget, or records that the walk is now truncated. */
        boolean mayQuery() {
            if (queriesLeft <= 0 || nanoClock.getAsLong() - deadlineNanos >= 0) {
                truncated = true;
                return false;
            }
            queriesLeft--;
            return true;
        }
    }

    static Result walk(String domain, TxtLookup lookup) {
        return walk(domain, lookup, System::nanoTime);
    }

    /**
     * Counts every RFC 7208 4.6.4 "lookup" mechanism (include/a/mx/ptr/exists/redirect - ip4/ip6/
     * all/exp don't count) across the full recursive SPF evaluation chain, following include:/
     * redirect= into the referenced domain's own SPF record and continuing the count there - the
     * single most common real-world SPF misconfiguration this product had no check for at all:
     * RFC 7208 mandates a hard PermError once the total exceeds 10, silently breaking SPF
     * validation for every mail server that enforces the limit (most modern ones do), even though
     * the top-level record "looks" fine to a human reading just it in isolation. A circular or
     * too-deep chain (visited-set/depth guard) stops counting further rather than looping forever -
     * already broken in a different way at that point, not this check's job to diagnose. Also
     * tracks ptr-mechanism usage anywhere in the chain along the way, since the walk already visits
     * every term - DNS_SPF_PTR_MECHANISM_DEPRECATED's own input.
     *
     * <p>Stops issuing queries once {@link #MAX_WALK_QUERIES} or {@link #MAX_WALK_TIME} is spent
     * (see the class javadoc). The "more than 10 lookups" finding still fires when that happens
     * at the query budget, with nothing special-cased: every query after the first is made on
     * behalf of an include/redirect that has already been counted, so a walk that used all 50
     * has counted at least 49 lookups. The count in that case is flagged as a lower bound
     * ({@link Result#truncated()}) rather than presented as exact. Mechanisms in records already
     * fetched keep being counted after the budget is gone - that needs no further queries - they
     * are just no longer followed.
     *
     * @param nanoClock {@link System#nanoTime} in production; a parameter so the time budget is
     *     testable without sleeping
     */
    static Result walk(String domain, TxtLookup lookup, LongSupplier nanoClock) {
        Walk walk = new Walk(lookup, nanoClock);
        visit(walk, domain, 0);
        if (walk.truncated) {
            log.warn(
                    "SPF walk for {} stopped at its budget ({} TXT queries / {}s) after counting {} lookup mechanism(s) "
                            + "- the include tree is larger than any valid SPF record's",
                    domain,
                    MAX_WALK_QUERIES,
                    MAX_WALK_TIME.toSeconds(),
                    walk.lookupCount);
        }
        if (walk.incomplete) {
            log.warn("SPF walk for {} could not resolve part of its include tree - lookup count is a lower bound", domain);
        }
        return new Result(walk.lookupCount, walk.usesPtr, walk.truncated, walk.incomplete);
    }

    private static void visit(Walk walk, String domain, int depth) {
        if (depth >= MAX_RECURSION_DEPTH || !walk.visited.add(domain.toLowerCase(Locale.ROOT))) {
            return;
        }
        if (!walk.mayQuery()) {
            return;
        }
        TxtAnswer answer = walk.lookup.txt(domain);
        if (!answer.answered()) {
            walk.incomplete = true;
            return;
        }
        answer.values().stream()
                .filter(t -> t.toLowerCase(Locale.ROOT).startsWith("v=spf1"))
                .findFirst()
                .ifPresent(record -> visitMechanisms(walk, record, depth));
    }

    private static void visitMechanisms(Walk walk, String spfRecord, int depth) {
        for (String term : spfRecord.split("\\s+")) {
            String lower = term.toLowerCase(Locale.ROOT);
            if (lower.startsWith("include:")) {
                walk.lookupCount++;
                followUnlessMacro(walk, term.substring("include:".length()), depth);
            } else if (lower.startsWith("redirect=")) {
                walk.lookupCount++;
                followUnlessMacro(walk, term.substring("redirect=".length()), depth);
            } else if (lower.equals("a") || lower.startsWith("a:") || lower.startsWith("a/")) {
                walk.lookupCount++;
            } else if (lower.equals("mx") || lower.startsWith("mx:") || lower.startsWith("mx/")) {
                walk.lookupCount++;
            } else if (lower.equals("ptr") || lower.startsWith("ptr:")) {
                walk.lookupCount++;
                walk.usesPtr = true;
            } else if (lower.startsWith("exists:")) {
                walk.lookupCount++;
            }
        }
    }

    /**
     * A macro target still costs a lookup when a receiver evaluates it (counted by the caller),
     * but which name it looks up depends on the message, so there is no record here to follow.
     */
    private static void followUnlessMacro(Walk walk, String target, int depth) {
        if (!containsMacro(target)) {
            visit(walk, target, depth + 1);
        }
    }

    private static final Pattern SPF_INCLUDE_PATTERN = Pattern.compile("include:([^\\s]+)", Pattern.CASE_INSENSITIVE);

    /**
     * Top-level {@code include:} mechanisms (nested includes-of-includes aren't followed - same
     * best-effort scope DnsRecordFetcher's DKIM selector probing already accepts) whose referenced
     * domain has no SPF TXT record of its own at all. The same takeover shape as a dangling MX
     * or CNAME: an SPF include only works because the referenced domain publishes SPF for it to
     * inherit - if nobody's there to answer, whoever registers that domain (if it's not even
     * registered at all) can add their own permissive SPF record and become an authorized
     * sender for this domain's mail.
     *
     * <p>Examines at most {@link #MAX_DANGLING_INCLUDE_CHECKS} distinct includes. Repeats of a
     * name already checked are skipped without a query (they used to be re-queried every time).
     *
     * <p>Only a resolver's definitive answer (NXDOMAIN, or TXT records none of which is SPF) makes
     * an include dangling; an unanswered lookup lands in {@link IncludeCheck#unknown()} instead.
     * Macro includes are skipped outright - see {@link #containsMacro}.
     */
    static List<String> findDanglingIncludes(List<String> txtRecords, TxtLookup lookup) {
        return checkIncludes(txtRecords, lookup).dangling();
    }

    static IncludeCheck checkIncludes(List<String> txtRecords, TxtLookup lookup) {
        List<String> dangling = new ArrayList<>();
        List<String> unknown = new ArrayList<>();
        Set<String> checked = new HashSet<>();
        for (String record : txtRecords) {
            if (!record.toLowerCase().startsWith("v=spf1")) {
                continue;
            }
            Matcher matcher = SPF_INCLUDE_PATTERN.matcher(record);
            while (matcher.find()) {
                String includeDomain = matcher.group(1);
                if (containsMacro(includeDomain)) {
                    continue;
                }
                if (!checked.add(includeDomain)) {
                    continue;
                }
                if (checked.size() > MAX_DANGLING_INCLUDE_CHECKS) {
                    log.warn(
                            "SPF record has more than {} include: mechanisms - dangling-include check stopped there",
                            MAX_DANGLING_INCLUDE_CHECKS);
                    return new IncludeCheck(dangling, unknown);
                }
                TxtAnswer answer = lookup.txt(includeDomain);
                if (!answer.answered()) {
                    unknown.add(includeDomain);
                    continue;
                }
                boolean hasSpf = answer.values().stream().anyMatch(t -> t.toLowerCase().startsWith("v=spf1"));
                if (!hasSpf) {
                    dangling.add(includeDomain);
                }
            }
        }
        return new IncludeCheck(dangling, unknown);
    }
}
