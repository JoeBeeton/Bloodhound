package org.freedonia.bloodhound.server.target;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.freedonia.bloodhound.server.target.dto.CreateTargetRequest;
import org.junit.jupiter.api.Test;

class HostnamePatternTest {

    @Test
    void matchesOrdinaryHostnames() {
        assertThat(HostnamePattern.PATTERN.matcher("example.com").matches()).isTrue();
        assertThat(HostnamePattern.PATTERN.matcher("sub.example.com").matches()).isTrue();
        assertThat(HostnamePattern.PATTERN.matcher("a-b.example.co.uk").matches()).isTrue();
    }

    @Test
    void rejectsAFragmentSmuggledHostname() {
        // The exact shape a security review found slipping past SubdomainController#add's old
        // suffix-only check: java.net.URI parses this string's host as just "central-server",
        // dropping everything from "#" on as a fragment.
        assertThat(HostnamePattern.PATTERN.matcher("central-server#.example.com").matches()).isFalse();
    }

    @Test
    void rejectsEmptyAndBareLabels() {
        assertThat(HostnamePattern.PATTERN.matcher("").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("example").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher(".example.com").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("example..com").matches()).isFalse();
    }

    @Test
    void rejectsOtherSchemeAndPathCharacters() {
        assertThat(HostnamePattern.PATTERN.matcher("https://example.com").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("example.com/path").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("example.com:8080").matches()).isFalse();
    }

    @Test
    void rejectsAnAllDigitFinalLabel_includingOctalLookingAndBareIpv4() {
        // Chromium/libc read these as IPv4 addresses with octal or shorthand parts (012.0.0.5 is
        // 10.0.0.5), while java.net.InetAddress reads 012.0.0.5 as the public 12.0.0.5 - see the
        // REGEX javadoc. None is a legitimate hostname: no public suffix is numeric.
        assertThat(HostnamePattern.PATTERN.matcher("012.0.0.5").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("0177.0.0.1").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("127.0.0.1").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("10.0.0.5").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("127.1").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("evil.example.123").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("sub.example.0").matches()).isFalse();
    }

    @Test
    void rejectsAHexFinalLabel() {
        // 0x7f.1 ends in a decimal label anyway; foo.0x7f and foo.0X are the WHATWG "ends in a
        // number" hex forms that browsers also treat as IPv4.
        assertThat(HostnamePattern.PATTERN.matcher("0x7f.1").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("foo.0x7f").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("foo.0XAC").matches()).isFalse();
        assertThat(HostnamePattern.PATTERN.matcher("foo.0x").matches()).isFalse();
    }

    @Test
    void stillAcceptsNumericLabelsAnywhereButTheEnd() {
        assertThat(HostnamePattern.PATTERN.matcher("123.example.com").matches()).isTrue();
        assertThat(HostnamePattern.PATTERN.matcher("10.0.0.1.example.com").matches()).isTrue();
        assertThat(HostnamePattern.PATTERN.matcher("012.0.0.5.example.org").matches()).isTrue();
        assertThat(HostnamePattern.PATTERN.matcher("www.3com.com").matches()).isTrue();
        assertThat(HostnamePattern.PATTERN.matcher("1password.com").matches()).isTrue();
        assertThat(HostnamePattern.PATTERN.matcher("example.co.uk").matches()).isTrue();
        assertThat(HostnamePattern.PATTERN.matcher("xn--bcher-kva.example").matches()).isTrue();
        // A final label that merely starts with digits or with "0x" but isn't a number is fine.
        assertThat(HostnamePattern.PATTERN.matcher("example.0xg").matches()).isTrue();
        assertThat(HostnamePattern.PATTERN.matcher("example.1a").matches()).isTrue();
    }

    @Test
    void createTargetRequestBeanValidation_usesTheSameRule() {
        // CreateTargetRequest's @Pattern references REGEX directly; this pins that the annotation
        // path (single-target create) rejects what the imperative bulk/subdomain paths reject.
        try (var factory = Validation.buildDefaultValidatorFactory()) {
            Validator validator = factory.getValidator();
            assertThat(validator.validate(new CreateTargetRequest("012.0.0.5", "OWN"))).isNotEmpty();
            assertThat(validator.validate(new CreateTargetRequest("foo.0x7f", "OWN"))).isNotEmpty();
            assertThat(validator.validate(new CreateTargetRequest("10.0.0.1.example.com", "OWN"))).isEmpty();
        }
    }
}
