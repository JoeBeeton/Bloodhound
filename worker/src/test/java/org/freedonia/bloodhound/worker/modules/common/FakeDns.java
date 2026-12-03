package org.freedonia.bloodhound.worker.modules.common;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup.Answer;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.MXRecord;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

/**
 * An in-memory {@link DnsLookup} for tests: names given records answer RECORDS for those types and
 * NODATA for the rest, names marked failing answer FAILED (SERVFAIL/timeout), and every other name
 * is NXDOMAIN - unless it sits under a zone configured as wildcarded or failing. Thread-safe, since
 * SubdomainDnsResolver queries from a pool. Never touches the network.
 */
public final class FakeDns implements DnsLookup {

    private static final String RESOLVER = FallbackDnsLookup.RESOLVER_PUBLIC;

    private final Map<String, Map<Integer, List<Record>>> records = new ConcurrentHashMap<>();
    private final Map<String, Set<Integer>> failing = new ConcurrentHashMap<>();
    private final Map<String, String> wildcardZones = new ConcurrentHashMap<>();
    private final Set<String> failingZones = ConcurrentHashMap.newKeySet();
    private final List<String> queries = Collections.synchronizedList(new ArrayList<>());

    public FakeDns a(String name, String... ips) {
        for (String ip : ips) {
            add(name, Type.A, new ARecord(name(name), DClass.IN, 300, address(ip)));
        }
        return this;
    }

    public FakeDns aaaa(String name, String... ips) {
        for (String ip : ips) {
            add(name, Type.AAAA, new AAAARecord(name(name), DClass.IN, 300, address(ip)));
        }
        return this;
    }

    public FakeDns cname(String name, String target) {
        return add(name, Type.CNAME, new CNAMERecord(name(name), DClass.IN, 300, name(target)));
    }

    public FakeDns ns(String name, String... targets) {
        for (String target : targets) {
            add(name, Type.NS, new NSRecord(name(name), DClass.IN, 300, name(target)));
        }
        return this;
    }

    public FakeDns mx(String name, String... targets) {
        for (String target : targets) {
            add(name, Type.MX, new MXRecord(name(name), DClass.IN, 300, 10, name(target)));
        }
        return this;
    }

    /** The name exists but has no records of any queried type. */
    public FakeDns exists(String name) {
        records.computeIfAbsent(norm(name), k -> new ConcurrentHashMap<>());
        return this;
    }

    /** Every query for this name gets no answer. */
    public FakeDns fail(String name) {
        failing.put(norm(name), Set.of());
        return this;
    }

    /** Queries of these types for this name get no answer; other types answer normally. */
    public FakeDns fail(String name, int... types) {
        Set<Integer> set = new HashSet<>();
        for (int type : types) {
            set.add(type);
        }
        failing.put(norm(name), Set.copyOf(set));
        return this;
    }

    /** Any otherwise-unconfigured name under {@code zone} has an A record pointing at {@code ip}. */
    public FakeDns wildcard(String zone, String ip) {
        wildcardZones.put(norm(zone), ip);
        return this;
    }

    /** Any otherwise-unconfigured name under {@code zone} gets no answer. */
    public FakeDns failUnder(String zone) {
        failingZones.add(norm(zone));
        return this;
    }

    /** Every query so far, as "name TYPE", in order. */
    public List<String> queries() {
        synchronized (queries) {
            return List.copyOf(queries);
        }
    }

    @Override
    public Answer lookup(String rawName, int type) {
        String name = norm(rawName);
        queries.add(name + " " + Type.string(type));
        Set<Integer> failingTypes = failing.get(name);
        if (failingTypes != null && (failingTypes.isEmpty() || failingTypes.contains(type))) {
            return Answer.FAILED;
        }
        Map<Integer, List<Record>> byType = records.get(name);
        if (byType != null) {
            List<Record> found = byType.get(type);
            return found == null || found.isEmpty() ? Answer.nodata(RESOLVER) : Answer.records(found, RESOLVER);
        }
        for (String zone : failingZones) {
            if (name.endsWith("." + zone)) {
                return Answer.FAILED;
            }
        }
        for (Map.Entry<String, String> zone : wildcardZones.entrySet()) {
            if (name.endsWith("." + zone.getKey())) {
                return type == Type.A
                        ? Answer.records(List.of(new ARecord(name(name), DClass.IN, 300, address(zone.getValue()))), RESOLVER)
                        : Answer.nodata(RESOLVER);
            }
        }
        return Answer.nxdomain(RESOLVER);
    }

    private FakeDns add(String name, int type, Record record) {
        records.computeIfAbsent(norm(name), k -> new ConcurrentHashMap<>())
                .computeIfAbsent(type, k -> Collections.synchronizedList(new ArrayList<>()))
                .add(record);
        return this;
    }

    private static String norm(String name) {
        String n = name.trim().toLowerCase(Locale.ROOT);
        return n.endsWith(".") ? n.substring(0, n.length() - 1) : n;
    }

    private static Name name(String name) {
        try {
            return Name.fromString(norm(name) + ".");
        } catch (Exception e) {
            throw new IllegalArgumentException(name, e);
        }
    }

    private static InetAddress address(String ip) {
        try {
            // Literal IPs only, so this never does a DNS lookup.
            return InetAddress.getByName(ip);
        } catch (Exception e) {
            throw new IllegalArgumentException(ip, e);
        }
    }
}
