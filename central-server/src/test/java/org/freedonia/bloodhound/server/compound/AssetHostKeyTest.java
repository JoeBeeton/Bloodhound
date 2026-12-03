package org.freedonia.bloodhound.server.compound;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class AssetHostKeyTest {

    @ParameterizedTest(name = "[{index}] \"{0}\" -> {1}")
    @CsvSource(
            delimiter = '|',
            value = {
                // bare host: path exposure, TLS cert/HSTS, header rules
                "www.example.com|www.example.com",
                "WWW.Example.COM|www.example.com",
                "www.example.com.|www.example.com",
                "'  www.example.com  '|www.example.com",
                // host:port: alt-port exposure probes and port rules
                "www.example.com:2375|www.example.com",
                "www.example.com:6379|www.example.com",
                // host: suffix - TLS_WEAK_PROTOCOL_SUPPORTED and cookie rules
                "www.example.com: TLSv1|www.example.com",
                "www.example.com: SSLv3|www.example.com",
                "www.example.com: __Host-session|www.example.com",
                // host (label) - EXPOSURE_LIVE_SECRET_DETECTED, EXPOSURE_SECRET_IN_PUBLIC_REPO, TECH_*, breach, botnet
                "www.example.com (.env)|www.example.com",
                "www.example.com (web.config/appsettings.json)|www.example.com",
                "example.com (example-org/repo/config.yml)|example.com",
                "www.example.com (jQuery 1.12.4)|www.example.com",
                "www.example.com (2001:db8::10)|www.example.com",
                // DNS record owner names
                "_dmarc.example.com|example.com",
                "selector1._domainkey.example.com|example.com",
                "s1._domainkey.mail.example.com|mail.example.com",
                "_mta-sts.example.com|example.com",
                "_smtp._tls.example.com|example.com",
                // URLs: NUCLEI_*, ZAP_*, EXPOSURE_JS_SOURCE_MAP
                "https://www.example.com/static/app.js.map|www.example.com",
                "https://www.example.com:8443/admin?x=1#frag|www.example.com",
                "http://user:p%40ss@www.example.com:8080/path|www.example.com",
                "HTTPS://WWW.EXAMPLE.COM|www.example.com",
                "https://www.example.com?q=a:b|www.example.com",
                // IPv4
                "192.0.2.10|192.0.2.10",
                "192.0.2.10:9200|192.0.2.10",
                "192.0.2.10: TLSv1|192.0.2.10",
                // IPv6 - bracketed with/without port, bare, bare with suffix, in a URL
                "[2001:db8::1]:443|2001:db8::1",
                "[2001:db8::1]|2001:db8::1",
                "2001:db8::1|2001:db8::1",
                "2001:DB8::1: TLSv1|2001:db8::1",
                "2001:db8::|2001:db8::",
                "https://[2001:db8::1]:8443/x|2001:db8::1",
                // something that is not a host of this target just stays its own key
                "ns1.dns-provider.example.net|ns1.dns-provider.example.net",
            })
    void hostKey(String asset, String expected) {
        assertThat(AssetHostKey.host(asset)).isEqualTo(expected);
    }

    @Test
    void nullAndBlankBecomeEmpty() {
        assertThat(AssetHostKey.host(null)).isEmpty();
        assertThat(AssetHostKey.host("   ")).isEmpty();
    }

    @ParameterizedTest(name = "[{index}] \"{0}\" -> {1}")
    @CsvSource(
            delimiter = '|',
            nullValues = "null",
            value = {
                "www.example.com:2375|2375",
                "[2001:db8::1]:2376|2376",
                "https://www.example.com:2376/version|2376",
                "http://user:pw@www.example.com:8080/|8080",
                // no explicit port: deliberately not the scheme default
                "https://www.example.com/x|null",
                "www.example.com|null",
                "www.example.com: TLSv1|null",
                "2001:db8::1|null",
                "www.example.com:notaport|null",
                "www.example.com:70000|null",
            })
    void port(String asset, Integer expected) {
        assertThat(AssetHostKey.port(asset)).isEqualTo(expected);
    }
}
