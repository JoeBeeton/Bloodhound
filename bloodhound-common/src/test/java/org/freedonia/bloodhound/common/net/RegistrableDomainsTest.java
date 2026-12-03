package org.freedonia.bloodhound.common.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class RegistrableDomainsTest {

    @Test
    void apexIsItsOwnRegistrableAndOrganizationalDomain() {
        assertEquals(Optional.of("example.com"), RegistrableDomains.registrableDomain("example.com"));
        assertEquals(Optional.of("example.com"), RegistrableDomains.organizationalDomain("example.com"));
    }

    @Test
    void subdomainMapsToItsApex() {
        assertEquals(Optional.of("example.com"), RegistrableDomains.registrableDomain("app.example.com"));
        assertEquals(Optional.of("example.com"), RegistrableDomains.organizationalDomain("a.b.app.example.com"));
    }

    @Test
    void multiLabelSuffixIsKeptWhole() {
        assertEquals(Optional.of("example.co.uk"), RegistrableDomains.registrableDomain("example.co.uk"));
        assertEquals(Optional.of("example.co.uk"), RegistrableDomains.registrableDomain("www.example.co.uk"));
        assertEquals(
                Optional.of(new RegistrableDomains.Split("example", "co.uk")),
                RegistrableDomains.organizationalSplit("mail.example.co.uk"));
    }

    @Test
    void privateSuffix_registrableIsThePlatformButOrganizationalIsTheCustomer() {
        assertEquals(Optional.of("github.io"), RegistrableDomains.registrableDomain("foo.github.io"));
        assertEquals(Optional.of("foo.github.io"), RegistrableDomains.organizationalDomain("foo.github.io"));
        assertEquals(Optional.of("foo.github.io"), RegistrableDomains.organizationalDomain("docs.foo.github.io"));
        assertTrue(RegistrableDomains.isUnderPrivateSuffix("foo.github.io"));
        assertFalse(RegistrableDomains.isUnderPrivateSuffix("app.example.com"));
        assertFalse(RegistrableDomains.isUnderPrivateSuffix("example.co.uk"));
    }

    @Test
    void aPublicSuffixHasNoRegistrableDomain() {
        assertEquals(Optional.empty(), RegistrableDomains.registrableDomain("co.uk"));
        assertEquals(Optional.empty(), RegistrableDomains.registrableDomain("com"));
        assertEquals(Optional.empty(), RegistrableDomains.organizationalDomain("github.io"));
        // github.io is a registered domain at the ICANN level even though it is a private suffix.
        assertEquals(Optional.of("github.io"), RegistrableDomains.registrableDomain("github.io"));
    }

    @Test
    void wildcardAndExceptionRules() {
        // *.kawasaki.jp makes any.kawasaki.jp a suffix; !city.kawasaki.jp is the exception.
        assertEquals(Optional.empty(), RegistrableDomains.registrableDomain("example.kawasaki.jp"));
        assertEquals(Optional.of("shop.example.kawasaki.jp"), RegistrableDomains.registrableDomain("shop.example.kawasaki.jp"));
        assertEquals(Optional.of("city.kawasaki.jp"), RegistrableDomains.registrableDomain("www.city.kawasaki.jp"));
    }

    @Test
    void trailingDotAndCaseAreNormalized() {
        assertEquals(Optional.of("example.com"), RegistrableDomains.registrableDomain("App.EXAMPLE.com."));
    }

    @Test
    void idnInUnicodeOrPunycodeComesBackAsPunycode() {
        assertEquals(Optional.of("xn--e1afmkfd.xn--p1ai"), RegistrableDomains.registrableDomain("www.пример.рф"));
        assertEquals(Optional.of("xn--e1afmkfd.xn--p1ai"), RegistrableDomains.registrableDomain("www.xn--e1afmkfd.xn--p1ai"));
    }

    @Test
    void ipLiteralsAndJunkHaveNone() {
        assertEquals(Optional.empty(), RegistrableDomains.registrableDomain("192.0.2.10"));
        assertEquals(Optional.empty(), RegistrableDomains.registrableDomain("2001:db8::1"));
        assertEquals(Optional.empty(), RegistrableDomains.registrableDomain("[2001:db8::1]"));
        assertEquals(Optional.empty(), RegistrableDomains.organizationalDomain(""));
        assertEquals(Optional.empty(), RegistrableDomains.organizationalDomain(null));
        assertEquals(Optional.empty(), RegistrableDomains.registrableDomain("localhost"));
        assertEquals(Optional.empty(), RegistrableDomains.registrableDomain("_dmarc.example.com"));
    }

    @Test
    void unlistedTldFallsBackToThePslDefaultRule() {
        assertEquals(Optional.of("example.notarealtld"), RegistrableDomains.registrableDomain("a.b.example.notarealtld"));
        assertEquals(Optional.of("example.notarealtld"), RegistrableDomains.organizationalDomain("a.example.notarealtld"));
    }

    @Test
    void selfAndAncestors_climbsToTheBoundInclusive() {
        assertEquals(
                List.of("a.b.example.com", "b.example.com", "example.com"),
                RegistrableDomains.selfAndAncestors("a.b.example.com", "example.com"));
        assertEquals(List.of("example.com"), RegistrableDomains.selfAndAncestors("example.com", "example.com"));
        assertEquals(List.of("example.com"), RegistrableDomains.selfAndAncestors("example.com.", null));
        // Not an ancestor (a label-boundary lookalike) - no climb at all.
        assertEquals(List.of("app.badexample.com"), RegistrableDomains.selfAndAncestors("app.badexample.com", "example.com"));
    }
}
