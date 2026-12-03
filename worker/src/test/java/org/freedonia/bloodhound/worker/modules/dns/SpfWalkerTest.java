package org.freedonia.bloodhound.worker.modules.dns;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.junit.jupiter.api.Test;

/**
 * The SPF include walk against a fake resolver - in particular against the tree a security
 * review described: every record includes 100 further names, five levels deep (10^10 names).
 * Before the budget existed the walk would have tried to visit all of them, one multi-second
 * DNS query each, on the job thread.
 */
class SpfWalkerTest {

    /** A resolver that makes up an answer for any name, counting how often it is asked. */
    private static final class FakeResolver implements SpfWalker.TxtLookup {
        final AtomicInteger queries = new AtomicInteger();
        final Map<String, List<String>> zone = new HashMap<>();
        /** Names whose lookup gets no answer from any resolver (SERVFAIL/timeout). */
        final java.util.Set<String> failing = new java.util.HashSet<>();
        final List<String> asked = new ArrayList<>();
        java.util.function.Function<String, List<String>> fallback = name -> List.of();

        @Override
        public SpfWalker.TxtAnswer txt(String name) {
            queries.incrementAndGet();
            asked.add(name);
            if (failing.contains(name)) {
                return SpfWalker.TxtAnswer.FAILED;
            }
            List<String> known = zone.get(name);
            return SpfWalker.TxtAnswer.of(known != null ? known : fallback.apply(name));
        }
    }

    /** Every name answers with an SPF record including {@code fanOut} distinct children of itself, down to {@code depth} levels. */
    private static FakeResolver highFanOutTree(int fanOut, int depth) {
        FakeResolver resolver = new FakeResolver();
        resolver.fallback = name -> {
            long level = name.chars().filter(c -> c == '.').count() - 1; // root "evil.example" is level 0
            if (level >= depth) {
                return List.of("v=spf1 -all");
            }
            String includes = IntStream.range(0, fanOut)
                    .mapToObj(i -> "include:n" + i + "." + name)
                    .collect(Collectors.joining(" "));
            return List.of("v=spf1 " + includes + " -all");
        };
        return resolver;
    }

    @Test
    void fanOut100Depth5_stopsAtTheQueryBudget_andStillReportsMoreThanTenLookups() {
        FakeResolver resolver = highFanOutTree(100, 5);
        long start = System.nanoTime();

        SpfWalker.Result result = SpfWalker.walk("evil.example", resolver);

        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertThat(resolver.queries.get())
                .as("TXT queries issued for a 10^10-name include tree")
                .isEqualTo(SpfWalker.MAX_WALK_QUERIES);
        assertThat(result.truncated()).isTrue();
        // The finding's trigger: > 10. A walk that stopped at the budget has counted far more.
        assertThat(result.lookupCount()).isGreaterThan(10);
        assertThat(elapsedMs).isLessThan(2_000);
    }

    @Test
    void budgetExhausted_theLookupLimitFindingStillFires_markedAsALowerBound() {
        // End to end through the parser: the DNS_SPF_LOOKUP_LIMIT_EXCEEDED finding must not be
        // lost just because the walk gave up counting early.
        SpfWalker.Result walk = SpfWalker.walk("evil.example", highFanOutTree(100, 5));
        DnsRecords records = new DnsRecords(
                List.of("v=spf1 include:n0.evil.example -all"), List.of("v=DMARC1; p=reject"), true, true, true, true,
                true, true, List.of("default"), false, List.of(), List.of(), 1L, walk.lookupCount(),
                List.of("v=DKIM1; p=abc"), walk.usesPtrMechanism(), 3600L, 600L, walk.truncated());

        List<RawFinding> findings = DnsPostureParser.parse("evil.example", records);

        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("DNS_SPF_LOOKUP_LIMIT_EXCEEDED");
            assertThat(f.evidence()).containsEntry("limit", 10).containsEntry("lookupCountIsLowerBound", true);
            assertThat((Integer) f.evidence().get("lookupCount")).isGreaterThan(10);
        });
    }

    @Test
    void exactCount_isNotMarkedAsALowerBound_inTheFindingEvidence() {
        DnsRecords records = new DnsRecords(
                List.of("v=spf1 include:a.example -all"), List.of("v=DMARC1; p=reject"), true, true, true, true, true,
                true, List.of("default"), false, List.of(), List.of(), 1L, 11, List.of("v=DKIM1; p=abc"), false,
                3600L, 600L);

        List<RawFinding> findings = DnsPostureParser.parse("example.com", records);

        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("DNS_SPF_LOOKUP_LIMIT_EXCEEDED");
            assertThat(f.evidence()).containsEntry("lookupCount", 11).doesNotContainKey("lookupCountIsLowerBound");
        });
    }

    @Test
    void ordinaryRecord_isCountedExactly_andNotTruncated() {
        // A realistic shape: two ESP includes, one of which chains to another, plus a/mx.
        FakeResolver resolver = new FakeResolver();
        resolver.zone.put("example.com", List.of("google-site-verification=x", "v=spf1 a mx include:_spf.esp.example include:mail.crm.example ~all"));
        resolver.zone.put("_spf.esp.example", List.of("v=spf1 include:_netblocks.esp.example ip4:192.0.2.0/24 ~all"));
        resolver.zone.put("_netblocks.esp.example", List.of("v=spf1 ip4:198.51.100.0/24 ~all"));
        resolver.zone.put("mail.crm.example", List.of("v=spf1 exists:%{i}.spf.crm.example ptr -all"));

        SpfWalker.Result result = SpfWalker.walk("example.com", resolver);

        // a, mx, include, include (top) + include (esp) + exists, ptr (crm) = 7
        assertThat(result.lookupCount()).isEqualTo(7);
        assertThat(result.usesPtrMechanism()).isTrue();
        assertThat(result.truncated()).isFalse();
        assertThat(resolver.queries.get()).isEqualTo(4);
    }

    @Test
    void elevenFlatIncludes_exactlyOverTheLimit_countedExactlyWithoutTruncation() {
        // The commonest real misconfiguration - just over 10 - must keep its exact count: the
        // budget is deliberately several times the RFC limit so this case never touches it.
        FakeResolver resolver = new FakeResolver();
        String includes = IntStream.range(0, 11).mapToObj(i -> "include:esp" + i + ".example").collect(Collectors.joining(" "));
        resolver.zone.put("example.com", List.of("v=spf1 " + includes + " -all"));
        resolver.fallback = name -> List.of("v=spf1 ip4:192.0.2.1 -all");

        SpfWalker.Result result = SpfWalker.walk("example.com", resolver);

        assertThat(result.lookupCount()).isEqualTo(11);
        assertThat(result.truncated()).isFalse();
    }

    @Test
    void circularIncludes_terminate_andAreNotReportedAsTruncated() {
        FakeResolver resolver = new FakeResolver();
        resolver.zone.put("a.example", List.of("v=spf1 include:b.example -all"));
        resolver.zone.put("b.example", List.of("v=spf1 include:A.EXAMPLE -all"));

        SpfWalker.Result result = SpfWalker.walk("a.example", resolver);

        assertThat(result.lookupCount()).isEqualTo(2);
        assertThat(result.truncated()).isFalse();
        assertThat(resolver.queries.get()).isEqualTo(2);
    }

    @Test
    void slowResolver_isCutOffByTheTimeBudget_evenWithQueryBudgetToSpare() {
        // Each lookup "takes" 8 seconds on a fake clock (the real worst case: two resolvers,
        // 4s timeout each). 60s of budget is spent after 8 queries, not 50.
        AtomicLong clock = new AtomicLong();
        FakeResolver resolver = highFanOutTree(100, 5);
        SpfWalker.TxtLookup slow = name -> {
            clock.addAndGet(8_000_000_000L);
            return resolver.txt(name);
        };

        SpfWalker.Result result = SpfWalker.walk("evil.example", slow, clock::get);

        assertThat(resolver.queries.get()).isEqualTo(8);
        assertThat(result.truncated()).isTrue();
    }

    @Test
    void noSpfRecordAtAll_isZeroLookups() {
        SpfWalker.Result result = SpfWalker.walk("example.com", new FakeResolver());

        assertThat(result).isEqualTo(new SpfWalker.Result(0, false, false));
    }

    @Test
    void danglingIncludes_areFound_forAnOrdinaryRecord() {
        FakeResolver resolver = new FakeResolver();
        resolver.zone.put("_spf.live.example", List.of("v=spf1 ip4:192.0.2.1 -all"));

        List<String> dangling = SpfWalker.findDanglingIncludes(
                List.of("unrelated=1", "v=spf1 include:_spf.live.example include:gone.example INCLUDE:also-gone.example -all"),
                resolver);

        assertThat(dangling).containsExactly("gone.example", "also-gone.example");
        assertThat(resolver.queries.get()).isEqualTo(3);
    }

    @Test
    void danglingIncludeCheck_examinesAtMostTwentyIncludes_howeverManyTheRecordCarries() {
        FakeResolver resolver = new FakeResolver(); // every include is "dangling": no SPF anywhere
        List<String> names = new ArrayList<>();
        for (int i = 0; i < 5_000; i++) {
            names.add("include:d" + i + ".example");
        }

        List<String> dangling =
                SpfWalker.findDanglingIncludes(List.of("v=spf1 " + String.join(" ", names) + " -all"), resolver);

        assertThat(resolver.queries.get()).isEqualTo(SpfWalker.MAX_DANGLING_INCLUDE_CHECKS);
        assertThat(dangling).hasSize(SpfWalker.MAX_DANGLING_INCLUDE_CHECKS).startsWith("d0.example", "d1.example");
    }

    @Test
    void danglingIncludeCheck_doesNotReQueryARepeatedInclude() {
        FakeResolver resolver = new FakeResolver();

        List<String> dangling = SpfWalker.findDanglingIncludes(
                List.of("v=spf1 include:gone.example include:gone.example include:gone.example -all"), resolver);

        assertThat(dangling).containsExactly("gone.example");
        assertThat(resolver.queries.get()).isEqualTo(1);
    }

    /**
     * A macro include ({@code %{ir}.%{v}...}) names nothing until a message is evaluated: looking up
     * the literal text asks for a name that cannot exist, which reported it as a HIGH dangling
     * include. It is skipped - not queried, not dangling.
     */
    @Test
    void macroInclude_isNotQueriedNorReportedDangling() {
        FakeResolver resolver = new FakeResolver();

        SpfWalker.IncludeCheck check = SpfWalker.checkIncludes(
                List.of("v=spf1 include:%{ir}.%{v}.%{d}.spf.example.net -all"), resolver);

        assertThat(check.dangling()).isEmpty();
        assertThat(check.unknown()).isEmpty();
        assertThat(resolver.queries.get()).isZero();
    }

    /** A real evaluator still spends a lookup on it, so the macro include counts toward the limit - it just isn't followed. */
    @Test
    void macroInclude_countsTowardTheLookupLimit_butIsNotFollowed() {
        FakeResolver resolver = new FakeResolver();
        resolver.zone.put("example.com", List.of("v=spf1 include:%{ir}.%{v}.%{d}.spf.example.net redirect=%{d}.example.org"));

        SpfWalker.Result result = SpfWalker.walk("example.com", resolver);

        assertThat(result.lookupCount()).isEqualTo(2);
        assertThat(resolver.asked).containsExactly("example.com");
        assertThat(result.incomplete()).isFalse();
    }

    /** SERVFAIL on an include target is not "publishes no SPF" - it is unknown, never dangling. */
    @Test
    void unansweredInclude_isUnknownNotDangling() {
        FakeResolver resolver = new FakeResolver();
        resolver.failing.add("flaky.example");

        SpfWalker.IncludeCheck check = SpfWalker.checkIncludes(
                List.of("v=spf1 include:flaky.example include:gone.example -all"), resolver);

        assertThat(check.dangling()).containsExactly("gone.example");
        assertThat(check.unknown()).containsExactly("flaky.example");
    }

    /** An unresolved subtree leaves the count a lower bound, flagged so "within the limit" is not concluded from it. */
    @Test
    void unansweredLookupInTheWalk_marksItIncomplete() {
        FakeResolver resolver = new FakeResolver();
        resolver.zone.put("example.com", List.of("v=spf1 include:flaky.example -all"));
        resolver.failing.add("flaky.example");

        SpfWalker.Result result = SpfWalker.walk("example.com", resolver);

        assertThat(result.lookupCount()).isEqualTo(1);
        assertThat(result.incomplete()).isTrue();
        assertThat(result.truncated()).isFalse();
    }
}
