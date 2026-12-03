package org.freedonia.bloodhound.worker.modules.dns;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.TextParseException;

/**
 * A security review found DnsZoneFetcher#attemptAxfr had no cap on AXFR record count/bytes at
 * all - dnsjava's default (handler-less) run() buffers every transferred record into one
 * in-memory list with no limit, bounded only by a 6-second idle timeout a fast-streaming
 * nameserver could avoid ever hitting. These tests cover the pure record-capping logic
 * (DnsZoneFetcher.CappedAxfrHandler) directly, without a real network transfer - attemptAxfr
 * itself makes a live DNS connection, so (like every other network-calling method in this
 * package) it isn't unit tested; this is the pure logic extracted from it that is.
 */
class DnsZoneFetcherTest {

    private static Record record(String hostname) throws TextParseException, UnknownHostException {
        return new ARecord(Name.fromString(hostname + "."), DClass.IN, 300, InetAddress.getByName("192.0.2.1"));
    }

    /** ~2.6KB on the wire (ten 255-byte TXT strings) - a few thousand of these cross MAX_AXFR_BYTES long before MAX_AXFR_RECORDS would. */
    private static Record bigRecord(String hostname) throws TextParseException {
        return new TXTRecord(
                Name.fromString(hostname + "."), DClass.IN, 300, java.util.Collections.nCopies(10, "x".repeat(255)));
    }

    @Test
    void underTheCap_collectsEveryRecord() throws Exception {
        DnsZoneFetcher.CappedAxfrHandler handler = new DnsZoneFetcher.CappedAxfrHandler();

        handler.handleRecord(record("a.example.com"));
        handler.handleRecord(record("b.example.com"));

        assertThat(handler.records).hasSize(2);
    }

    @Test
    void exceedingTheCap_throwsAxfrRecordCapExceeded_afterCollectingExactlyTheCappedAmount() throws Exception {
        DnsZoneFetcher.CappedAxfrHandler handler = new DnsZoneFetcher.CappedAxfrHandler();
        for (int i = 0; i < DnsZoneFetcher.MAX_AXFR_RECORDS; i++) {
            handler.handleRecord(record(i + ".example.com"));
        }

        assertThatThrownBy(() -> handler.handleRecord(record("one-too-many.example.com")))
                .isInstanceOf(DnsZoneFetcher.AxfrRecordCapExceeded.class);
        // The cap-exceeding record itself is never added - the transfer stops exactly at the cap,
        // not one past it.
        assertThat(handler.records).hasSize(DnsZoneFetcher.MAX_AXFR_RECORDS);
    }

    /**
     * A rules-parity review found the record-count cap alone assumes every record is small -
     * a handful of oversized records (TXT/RRSIG, say) could exhaust significant memory well
     * before hitting 50,000 of them. This proves the byte cap trips first in exactly that shape.
     */
    @Test
    void exceedingTheByteCap_throwsBeforeEverReachingTheRecordCountCap() throws Exception {
        DnsZoneFetcher.CappedAxfrHandler handler = new DnsZoneFetcher.CappedAxfrHandler();

        assertThatThrownBy(() -> {
            for (int i = 0; i < DnsZoneFetcher.MAX_AXFR_RECORDS; i++) {
                handler.handleRecord(bigRecord(i + ".example.com"));
            }
        }).isInstanceOf(DnsZoneFetcher.AxfrRecordCapExceeded.class);

        assertThat(handler.records.size()).isLessThan(DnsZoneFetcher.MAX_AXFR_RECORDS);
    }

    @Test
    void axfrRecordCapExceeded_isUnchecked_soItCanEscapeTheInterfacesCheckedThrowsClause() {
        // handleRecord's own declared signature only permits a checked ZoneTransferException -
        // the whole point of this exception being a RuntimeException is that it can still
        // propagate through that signature undeclared, straight past dnsjava's internal transfer
        // loop to attemptAxfr's own catch block.
        assertThat(RuntimeException.class).isAssignableFrom(DnsZoneFetcher.AxfrRecordCapExceeded.class);
    }

    // ---- coverage: which nameservers this run could not probe at all ----------------------------
    // Both cases stop before any direct connection, so these need no network.

    @Test
    void nsLookupUnanswered_isIncomplete_notACleanZone() {
        DnsZoneFetcher fetcher = new DnsZoneFetcher(
                (name, type) -> org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup.Answer.FAILED);

        DnsZoneFetcher.ZoneCheck zone = fetcher.fetchWithCoverage("example.com", false);

        assertThat(zone.results()).isEmpty();
        assertThat(zone.complete()).isFalse();
        assertThat(zone.unknownLookups()).containsExactly("example.com NS");
    }

    @Test
    void nameserverAddressUnanswered_isIncomplete() throws Exception {
        org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup.Answer ns =
                org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup.Answer.records(
                        List.of(new org.xbill.DNS.NSRecord(
                                Name.fromString("example.com."), DClass.IN, 300, Name.fromString("ns1.example.net."))),
                        "public");
        DnsZoneFetcher fetcher = new DnsZoneFetcher((name, type) -> type == org.xbill.DNS.Type.NS
                ? ns
                : org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup.Answer.FAILED);

        DnsZoneFetcher.ZoneCheck zone = fetcher.fetchWithCoverage("example.com", false);

        assertThat(zone.complete()).isFalse();
        assertThat(zone.unknownLookups()).containsExactly("ns1.example.net A");
    }

    @Test
    void definitivelyNoNameservers_isComplete() {
        DnsZoneFetcher fetcher = new DnsZoneFetcher(
                (name, type) -> org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup.Answer.nxdomain("public"));

        assertThat(fetcher.fetchWithCoverage("example.com", false).complete()).isTrue();
    }

    @Test
    void unreachableNameserver_makesTheCheckIncomplete() {
        DnsZoneFetcher.ZoneCheck zone = new DnsZoneFetcher.ZoneCheck(
                List.of(new DnsZoneFetcher.NsCheckResult("ns1.example.net", false, 0, true, false)), List.of());

        assertThat(zone.complete()).isFalse();
    }

    /**
     * Pins the case a rule-IT failure raised suspicion about: a nameserver that was reached and
     * transferred the zone must count as fully evaluated and still produce the CRITICAL finding.
     * Only a nameserver with no conversation at all (reachable=false) makes the zone incomplete.
     */
    @Test
    void reachableAxfrAllowingNameserver_isCompleteAndStillReported() {
        DnsZoneFetcher.ZoneCheck zone = new DnsZoneFetcher.ZoneCheck(
                List.of(new DnsZoneFetcher.NsCheckResult("ns1.example.com", true, 42, true, true, false)), List.of());

        assertThat(zone.complete()).isTrue();
        assertThat(DnsZoneDecisionLogic.decide(zone.results()))
                .extracting(org.freedonia.bloodhound.common.findings.RawFinding::ruleId)
                .containsExactly("DNS_ZONE_TRANSFER_ALLOWED");
    }

    // ---- AXFR: a refusal vs no answer ----------------------------------------------------------

    @Test
    void axfrRefusedByTheServer_isADefinitiveNo() {
        assertThat(DnsZoneFetcher.isDefinitiveRefusal(new org.xbill.DNS.ZoneTransferException("REFUSED"))).isTrue();
    }

    @Test
    void axfrConnectionClosedByTheServer_isADefinitiveNo() {
        assertThat(DnsZoneFetcher.isDefinitiveRefusal(new java.io.EOFException())).isTrue();
    }

    /** dnsjava's TCPClient throws SocketTimeoutException on a timeout - that is no answer, not a refusal. */
    @Test
    void axfrTimeout_isInconclusive() {
        assertThat(DnsZoneFetcher.isDefinitiveRefusal(new java.net.SocketTimeoutException())).isFalse();
    }

    @Test
    void axfrConnectionResetOrNetworkError_isInconclusive() {
        assertThat(DnsZoneFetcher.isDefinitiveRefusal(new java.net.SocketException("Connection reset"))).isFalse();
        assertThat(DnsZoneFetcher.isDefinitiveRefusal(new java.io.IOException("Network is unreachable"))).isFalse();
    }

    /**
     * A reachable nameserver whose AXFR (or recursion) probe timed out leaves the zone check
     * incomplete, so DnsZoneExploitModule lists the rules unevaluated and an open
     * DNS_ZONE_TRANSFER_ALLOWED survives the run instead of resolving and coming back next time.
     */
    @Test
    void reachableNameserverWithInconclusiveProbe_makesTheCheckIncomplete() {
        DnsZoneFetcher.ZoneCheck zone = new DnsZoneFetcher.ZoneCheck(
                List.of(new DnsZoneFetcher.NsCheckResult("ns1.example.com", false, 0, true, true, false, true)), List.of());

        assertThat(zone.complete()).isFalse();
        assertThat(DnsZoneDecisionLogic.decide(zone.results())).isEmpty();
    }

    @Test
    void reachableNameserverThatRefusedAxfr_isACompleteClean() {
        DnsZoneFetcher.ZoneCheck zone = new DnsZoneFetcher.ZoneCheck(
                List.of(new DnsZoneFetcher.NsCheckResult("ns1.example.com", false, 0, true, true, false, false)), List.of());

        assertThat(zone.complete()).isTrue();
    }
}
