package org.freedonia.bloodhound.worker.modules.common;

/**
 * One name/type DNS query with an answered-vs-failed outcome - {@link FallbackDnsLookup} in
 * production. An interface only so the fetchers built on it can be driven by a fake resolver in
 * unit tests: the tri-state decisions they make (present / definitively absent / unknown) are
 * the whole point of the September false-positive fix and must be testable without a network.
 */
@FunctionalInterface
public interface DnsLookup {
    FallbackDnsLookup.Answer lookup(String name, int type);
}
