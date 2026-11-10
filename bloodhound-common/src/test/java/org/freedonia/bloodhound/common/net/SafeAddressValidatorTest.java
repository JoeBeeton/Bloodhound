package org.freedonia.bloodhound.common.net;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import org.junit.jupiter.api.Test;

class SafeAddressValidatorTest {

    private static InetAddress ip(String literal) throws UnknownHostException {
        return InetAddress.getByName(literal);
    }

    @Test
    void publicIpv4_safe() throws Exception {
        assertTrue(SafeAddressValidator.isSafeToConnect(ip("8.8.8.8")));
    }

    @Test
    void reservedIpv4Ranges_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("198.18.0.1")));
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("198.19.255.254")));
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("192.0.0.8")));
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("240.0.0.1")));
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("255.255.255.255")));
        // Neighbours of those ranges stay public.
        assertTrue(SafeAddressValidator.isSafeToConnect(ip("198.20.0.1")));
        assertTrue(SafeAddressValidator.isSafeToConnect(ip("192.0.3.1")));
    }

    @Test
    void localUseNat64Prefix_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("64:ff9b:1::a00:1")));
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("64:ff9b:1:ffff::8.8.8.8")));
    }

    @Test
    void sixToFourEmbeddingAPrivateIpv4_unsafe_publicOneSafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("2002:7f00:1::1")));
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("2002:a9fe:a9fe::")));
        assertTrue(SafeAddressValidator.isSafeToConnect(ip("2002:808:808::1")));
    }

    @Test
    void privateIpv4_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("10.0.0.1")));
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("192.168.1.1")));
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("172.16.0.1")));
    }

    @Test
    void loopbackIpv4_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("127.0.0.1")));
    }

    @Test
    void linkLocalIpv4Metadata_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("169.254.169.254")));
    }

    @Test
    void cgnatIpv4_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("100.64.0.1")));
    }

    @Test
    void thisNetworkIpv4_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("0.1.2.3")));
    }

    @Test
    void publicIpv6_safe() throws Exception {
        // Google Public DNS
        assertTrue(SafeAddressValidator.isSafeToConnect(ip("2001:4860:4860::8888")));
    }

    @Test
    void ipv6UniqueLocalAddress_unsafe() throws Exception {
        // fd00::/8 - the real-world-common half of the fc00::/7 ULA range - and the
        // regression case for the SSRF-guard gap this test class exists to close:
        // Inet6Address.isSiteLocalAddress() does NOT recognize this range.
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("fd12:3456:789a::1")));
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("fd00::1")));
    }

    @Test
    void ipv6UniqueLocalAddress_fc00Half_alsoUnsafe() throws Exception {
        // The other half of fc00::/7 (the "locally assigned" bit unset) - less common
        // in practice than fd00::/8 but still within the blocked range.
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("fc00::1")));
    }

    @Test
    void ipv6JustBelowUlaRange_stillSafe() throws Exception {
        // fb00::1 - one below fc00::/7's start (0xFC) - must NOT be caught by the new
        // check, confirming the (first & 0xFE) == 0xFC mask is exact, not overbroad.
        assertTrue(SafeAddressValidator.isSafeToConnect(ip("fbff::1")));
    }

    @Test
    void ipv6JustAboveUlaRange_stillSafe() throws Exception {
        // fe00::1 - one above fc00::/7's end (0xFD) - must NOT be caught either.
        assertTrue(SafeAddressValidator.isSafeToConnect(ip("fe00::1")));
    }

    @Test
    void ipv6DeprecatedSiteLocal_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("fec0::1")));
    }

    @Test
    void ipv6LinkLocal_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("fe80::1")));
    }

    @Test
    void ipv6Loopback_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("::1")));
    }

    @Test
    void ipv6Multicast_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("ff02::1")));
    }

    @Test
    void ipv4MappedIpv6PrivateLiteral_normalizedAndUnsafe() throws Exception {
        // The JDK normalizes this to an Inet4Address before it ever reaches this
        // validator, so it correctly hits the IPv4 branch rather than slipping past
        // both address-family checks.
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("::ffff:10.0.0.1")));
    }

    @Test
    void ipv4CompatibleIpv6_loopback_unsafe() throws Exception {
        // A security review found this bypassed the guard entirely - confirmed live, on this
        // project's own JDK, that isSafeToConnect() returned true (safe!) here before the fix.
        // Unlike IPv4-MAPPED ("::ffff:a.b.c.d", which the JDK normalizes to a 4-byte Inet4Address
        // before this validator ever sees it), IPv4-COMPATIBLE ("::a.b.c.d", the deprecated RFC
        // 4291 form without "ffff:") stays a genuine 16-byte Inet6Address, so isLoopbackAddress()
        // never matches it and the IPv4-only RFC1918/CGNAT checks never run either.
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("::127.0.0.1")));
    }

    @Test
    void ipv4CompatibleIpv6_cloudMetadata_unsafe() throws Exception {
        // The most severe form of the same gap: a real path to IMDS credential theft on a cloud
        // deployment via a crafted AAAA record. Confirmed live returning true (safe!) before the
        // fix - the exact same bypass as the loopback case above, just against 169.254.169.254
        // instead of 127.0.0.1.
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("::169.254.169.254")));
    }

    @Test
    void ipv4CompatibleIpv6_privateRange_unsafe() throws Exception {
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("::10.0.0.1")));
    }

    @Test
    void ipv4CompatibleIpv6_publicAddress_stillSafe() throws Exception {
        // Confirms the unwrap-and-recurse doesn't overcorrect into rejecting a genuinely public
        // embedded address.
        assertTrue(SafeAddressValidator.isSafeToConnect(ip("::8.8.8.8")));
    }

    @Test
    void nat64_embeddedPrivateAddress_unsafe() throws Exception {
        // 64:ff9b::/96 (RFC 6052) with 10.0.0.1 embedded in the last 4 bytes.
        assertFalse(SafeAddressValidator.isSafeToConnect(ip("64:ff9b::a00:1")));
    }

    @Test
    void nat64_embeddedPublicAddress_stillSafe() throws Exception {
        assertTrue(SafeAddressValidator.isSafeToConnect(ip("64:ff9b::808:808")));
    }

    @Test
    void requireSafeIfResolvable_ipv4CompatibleMetadataLiteral_throws() {
        assertThrows(IOException.class, () -> SafeAddressValidator.requireSafeIfResolvable("::169.254.169.254"));
    }

    @Test
    void requireSafeIfResolvable_ipv6UlaLiteral_throws() {
        assertThrows(IOException.class, () -> SafeAddressValidator.requireSafeIfResolvable("fd00::1"));
    }

    @Test
    void requireResolvableAndSafe_unresolvableHostname_throws_unlikeRequireSafeIfResolvable() throws Exception {
        // ".invalid" is reserved by RFC 2606 to never resolve.
        String unresolvable = "definitely-not-a-real-host.invalid";
        SafeAddressValidator.requireSafeIfResolvable(unresolvable); // lenient variant: no throw
        assertThrows(IOException.class, () -> SafeAddressValidator.requireResolvableAndSafe(unresolvable));
    }

    @Test
    void requireResolvableAndSafe_hexShorthandJavaCannotParse_throws() {
        // Java treats this as a DNS name that fails to resolve; Chromium reads it as 127.0.0.1.
        assertThrows(IOException.class, () -> SafeAddressValidator.requireResolvableAndSafe("0x7f.1"));
    }

    @Test
    void requireResolvableAndSafe_privateAndLoopbackLiterals_throw() {
        assertThrows(IOException.class, () -> SafeAddressValidator.requireResolvableAndSafe("127.0.0.1"));
        assertThrows(IOException.class, () -> SafeAddressValidator.requireResolvableAndSafe("172.20.0.10"));
        assertThrows(IOException.class, () -> SafeAddressValidator.requireResolvableAndSafe("::1"));
    }

    @Test
    void requireResolvableAndSafe_publicLiteral_passes() throws Exception {
        SafeAddressValidator.requireResolvableAndSafe("8.8.8.8");
    }

    @Test
    void endsInANumber_numericOrHexFinalLabel_true() {
        assertTrue(SafeAddressValidator.endsInANumber("012.0.0.5"));
        assertTrue(SafeAddressValidator.endsInANumber("127.1"));
        assertTrue(SafeAddressValidator.endsInANumber("2130706433"));
        assertTrue(SafeAddressValidator.endsInANumber("0x7f.1"));
        assertTrue(SafeAddressValidator.endsInANumber("foo.0x7f"));
        assertTrue(SafeAddressValidator.endsInANumber("foo.0X"));
        assertTrue(SafeAddressValidator.endsInANumber("evil.example.123"));
        assertTrue(SafeAddressValidator.endsInANumber("10.0.0.1."));
    }

    @Test
    void endsInANumber_ordinaryHostnames_false() {
        assertFalse(SafeAddressValidator.endsInANumber("example.com"));
        assertFalse(SafeAddressValidator.endsInANumber("123.example.com"));
        assertFalse(SafeAddressValidator.endsInANumber("10.0.0.1.example.com"));
        assertFalse(SafeAddressValidator.endsInANumber("www.example.co.uk"));
        assertFalse(SafeAddressValidator.endsInANumber("xn--bcher-kva.example"));
        assertFalse(SafeAddressValidator.endsInANumber("example.0xg"));
        assertFalse(SafeAddressValidator.endsInANumber("example.com."));
        assertFalse(SafeAddressValidator.endsInANumber(""));
        assertFalse(SafeAddressValidator.endsInANumber(null));
    }

    // parseAllowlist coverage - the actual env-var-to-static-field wiring (BLOODHOUND_SSRF_
    // ALLOWLIST -> ALLOWLISTED_HOSTNAMES, read once at class load) isn't exercised here since
    // that would need a real env var set before this JVM starts; live-verified instead (see the
    // network-segmentation/docker-compose commit) against the actual dev-fixtures juiceshop.local
    // scenario this allowlist exists for.

    @Test
    void parseAllowlist_nullOrBlank_producesEmptySet() {
        assertTrue(SafeAddressValidator.parseAllowlist(null).isEmpty());
        assertTrue(SafeAddressValidator.parseAllowlist("").isEmpty());
        assertTrue(SafeAddressValidator.parseAllowlist("   ").isEmpty());
    }

    @Test
    void parseAllowlist_singleHostname_normalizedToLowercase() {
        assertTrue(SafeAddressValidator.parseAllowlist("Juiceshop.Local").contains("juiceshop.local"));
    }

    @Test
    void parseAllowlist_multipleHostnames_trimmedAndSplit() {
        var result = SafeAddressValidator.parseAllowlist(" juiceshop.local , other.internal ,,  ");
        assertTrue(result.contains("juiceshop.local"));
        assertTrue(result.contains("other.internal"));
        assertTrue(result.size() == 2, "blank entries from doubled/trailing commas must not become empty-string entries");
    }
}
