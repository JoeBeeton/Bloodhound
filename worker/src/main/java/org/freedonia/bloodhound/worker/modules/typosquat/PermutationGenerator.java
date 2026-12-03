package org.freedonia.bloodhound.worker.modules.typosquat;

import java.net.IDN;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.freedonia.bloodhound.common.net.RegistrableDomains;

/**
 * Generates typosquat/lookalike-domain candidates for a root domain, covering
 * the standard technique categories (the same taxonomy the open-source
 * dnstwist tool uses as its reference - this is an independent
 * implementation, not a dependency on that tool).
 *
 * <p>The domain is split with the Public Suffix List (see {@link RegistrableDomains#organizationalSplit}):
 * the label permuted is the organizational domain's own label and the suffix is kept whole. The
 * old last-dot split permuted "example.co" under "uk" for example.co.uk - spending the candidate
 * cap on names like "example.c0.uk" and "exampleco.uk" that are other registrations entirely -
 * and for a sub-domain target (app.example.com) permuted "app.example", generating sub-domains
 * of unrelated zones instead of lookalikes of the brand. A target that is not under a known
 * suffix falls back to the PSL default rule (last label is the suffix).
 *
 * <p>Techniques are added in an order that puts the small, high-confidence
 * categories (TLD swap, homoglyph) first and the length-scaling ones
 * (adjacent-key substitution is the largest - roughly 4 variants per
 * character) last, so if a long domain name pushes past {@link
 * #MAX_CANDIDATES} it's the bulkiest category that gets truncated, not the
 * classic, highest-signal ones.
 */
public final class PermutationGenerator {

    public record Candidate(String domain, String permutationType) {}

    /** Bounds total output regardless of label length - keeps DNS-checking work per scan predictable. */
    private static final int MAX_CANDIDATES = 100;

    private static final List<String> GENERIC_TLD_SWAPS = List.of("net", "org", "co", "io", "info", "biz");
    /** ".com"-specific tricks: dropping a single letter from "com" yields these two real, commonly-abused TLDs. */
    private static final List<String> COM_SPECIFIC_TLD_SWAPS = List.of("cm", "om");

    // Small, high-confidence ASCII-only confusable substitutions, applied once per occurrence in the label.
    private static final List<String[]> HOMOGLYPHS = List.of(
            new String[] {"o", "0"},
            new String[] {"0", "o"},
            new String[] {"l", "1"},
            new String[] {"i", "1"},
            new String[] {"s", "5"},
            new String[] {"e", "3"},
            new String[] {"a", "4"},
            new String[] {"m", "rn"});

    /**
     * A small, high-confidence set of Cyrillic letters that render as visually identical (or
     * near-identical in most fonts) to their Latin counterpart - the exact substitutions
     * documented in real IDN-homograph phishing campaigns, not an exhaustive confusables-database
     * sweep (Unicode's own confusables.txt runs to thousands of entries, most useless for a
     * domain-squatting check since they're not plausible single-character swaps a victim would
     * overlook). Each entry is one Latin character mapped to one visually-matching Cyrillic
     * codepoint; {@link #addIdnHomographs} substitutes one occurrence at a time, same one-swap-
     * per-candidate discipline {@link #addHomoglyphs} already uses for ASCII confusables.
     */
    private static final Map<Character, Character> CYRILLIC_CONFUSABLES = Map.of(
            'a', 'а', // а CYRILLIC SMALL LETTER A
            'e', 'е', // е CYRILLIC SMALL LETTER IE
            'o', 'о', // о CYRILLIC SMALL LETTER O
            'p', 'р', // р CYRILLIC SMALL LETTER ER
            'c', 'с', // с CYRILLIC SMALL LETTER ES
            'x', 'х', // х CYRILLIC SMALL LETTER HA
            'y', 'у'); // у CYRILLIC SMALL LETTER U

    private static final Map<Character, String> QWERTY_ADJACENT = buildQwertyAdjacency();

    private PermutationGenerator() {}

    public static List<Candidate> generate(String rootDomain) {
        Optional<RegistrableDomains.Split> split = RegistrableDomains.organizationalSplit(rootDomain);
        if (split.isEmpty()) {
            return List.of();
        }
        String label = split.get().label();
        // "tld" below is the whole public suffix ("co.uk"), swapped and re-attached as one unit.
        String tld = split.get().suffix();

        // domain -> first-assigned permutation type. LinkedHashMap for determinism, and putIfAbsent
        // gives a stable pick on the rare occasion two techniques generate the same string.
        Map<String, String> byDomain = new LinkedHashMap<>();

        addTldSwaps(label, tld, byDomain);
        addHomoglyphs(label, tld, byDomain);
        addIdnHomographs(label, tld, byDomain);
        addOmissions(label, tld, byDomain);
        addDuplications(label, tld, byDomain);
        addTranspositions(label, tld, byDomain);
        addHyphenations(label, tld, byDomain);
        addAdjacentKeySubstitutions(label, tld, byDomain);

        byDomain.remove(split.get().domain());

        List<Candidate> result = new ArrayList<>();
        for (Map.Entry<String, String> entry : byDomain.entrySet()) {
            if (result.size() >= MAX_CANDIDATES) {
                break;
            }
            result.add(new Candidate(entry.getKey(), entry.getValue()));
        }
        return result;
    }

    private static void addOmissions(String label, String tld, Map<String, String> out) {
        for (int i = 0; i < label.length(); i++) {
            String variant = label.substring(0, i) + label.substring(i + 1);
            if (!variant.isEmpty()) {
                put(out, variant + "." + tld, "OMISSION");
            }
        }
    }

    private static void addDuplications(String label, String tld, Map<String, String> out) {
        for (int i = 0; i < label.length(); i++) {
            String variant = label.substring(0, i + 1) + label.charAt(i) + label.substring(i + 1);
            put(out, variant + "." + tld, "DUPLICATION");
        }
    }

    private static void addTranspositions(String label, String tld, Map<String, String> out) {
        for (int i = 0; i < label.length() - 1; i++) {
            char[] chars = label.toCharArray();
            char tmp = chars[i];
            chars[i] = chars[i + 1];
            chars[i + 1] = tmp;
            put(out, new String(chars) + "." + tld, "TRANSPOSITION");
        }
    }

    private static void addAdjacentKeySubstitutions(String label, String tld, Map<String, String> out) {
        for (int i = 0; i < label.length(); i++) {
            String adjacent = QWERTY_ADJACENT.get(label.charAt(i));
            if (adjacent == null) {
                continue;
            }
            for (char replacement : adjacent.toCharArray()) {
                String variant = label.substring(0, i) + replacement + label.substring(i + 1);
                put(out, variant + "." + tld, "ADJACENT_KEY_SUBSTITUTION");
            }
        }
    }

    private static void addHomoglyphs(String label, String tld, Map<String, String> out) {
        for (String[] pair : HOMOGLYPHS) {
            String from = pair[0];
            String to = pair[1];
            int idx = label.indexOf(from);
            while (idx >= 0) {
                String variant = label.substring(0, idx) + to + label.substring(idx + from.length());
                put(out, variant + "." + tld, "HOMOGLYPH");
                idx = label.indexOf(from, idx + 1);
            }
        }
    }

    /**
     * One Cyrillic-confusable substitution per candidate (same one-swap-per-candidate discipline
     * as {@link #addHomoglyphs}), then punycode-encoded via {@link IDN#toASCII} - the actual
     * registrable/resolvable wire form (e.g. "xn--pple-43d.com" for a domain that *renders* as
     * "аpple.com"), not the raw Unicode string, which is never what gets registered in a DNS zone.
     * {@code IDN.toASCII} can reject a small number of inputs (invalid bidi ordering, a label that
     * happens to collide with the ACE prefix) - skipped silently rather than guessed at, same
     * "silence over a fabricated candidate" discipline this whole module already follows.
     */
    private static void addIdnHomographs(String label, String tld, Map<String, String> out) {
        for (int i = 0; i < label.length(); i++) {
            Character confusable = CYRILLIC_CONFUSABLES.get(label.charAt(i));
            if (confusable == null) {
                continue;
            }
            String unicodeVariant = label.substring(0, i) + confusable + label.substring(i + 1);
            try {
                String punycode = IDN.toASCII(unicodeVariant + "." + tld);
                put(out, punycode, "IDN_HOMOGRAPH");
            } catch (IllegalArgumentException notEncodable) {
                // Not every substitution produces a validly-encodable label (e.g. bidi rule
                // violations from mixing scripts) - skip rather than report a candidate that
                // could never actually be registered.
            }
        }
    }

    private static void addHyphenations(String label, String tld, Map<String, String> out) {
        for (int i = 1; i < label.length(); i++) {
            String variant = label.substring(0, i) + "-" + label.substring(i);
            put(out, variant + "." + tld, "HYPHENATION");
        }
    }

    private static void addTldSwaps(String label, String tld, Map<String, String> out) {
        for (String swap : GENERIC_TLD_SWAPS) {
            if (!swap.equals(tld)) {
                put(out, label + "." + swap, "TLD_SWAP");
            }
        }
        if ("com".equals(tld)) {
            for (String swap : COM_SPECIFIC_TLD_SWAPS) {
                put(out, label + "." + swap, "TLD_SWAP");
            }
        }
    }

    private static void put(Map<String, String> out, String domain, String type) {
        out.putIfAbsent(domain, type);
    }

    private static Map<Character, String> buildQwertyAdjacency() {
        Map<Character, String> m = new HashMap<>();
        m.put('q', "wa");
        m.put('w', "qeas");
        m.put('e', "wrsd");
        m.put('r', "etdf");
        m.put('t', "ryfg");
        m.put('y', "tugh");
        m.put('u', "yihj");
        m.put('i', "uojk");
        m.put('o', "ipkl");
        m.put('p', "ol");
        m.put('a', "qwsz");
        m.put('s', "awedxz");
        m.put('d', "serfcx");
        m.put('f', "drtgvc");
        m.put('g', "ftyhbv");
        m.put('h', "gyujnb");
        m.put('j', "huikmn");
        m.put('k', "jiolm");
        m.put('l', "kop");
        m.put('z', "asx");
        m.put('x', "zsdc");
        m.put('c', "xdfv");
        m.put('v', "cfgb");
        m.put('b', "vghn");
        m.put('n', "bhjm");
        m.put('m', "njk");
        return m;
    }
}
