package org.freedonia.bloodhound.worker.modules.portscan;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.junit.jupiter.api.Test;

class DeepPortScanDecisionLogicTest {

    private static PortDetail port(int id) {
        return new PortDetail(id, null, null, null, Map.of(), "IPv4");
    }

    private static PortDetail port(int id, String name, String product, String version) {
        return new PortDetail(id, name, product, version, Map.of(), "IPv4");
    }

    private static PortDetail port(int id, String family) {
        return new PortDetail(id, null, null, null, Map.of(), family);
    }

    private static PortDetail smbPort(int id, boolean confirmed) {
        Map<String, String> scriptOutputs = confirmed ? Map.of("smb-rpc-confirmed", "true") : Map.of();
        return new PortDetail(id, "microsoft-ds", "Samba", "4.15.0", scriptOutputs, "IPv4");
    }

    private static PortDetail portWithScript(int id, String scriptId, String output) {
        return new PortDetail(id, "ftp", "vsftpd", "3.0.3", Map.of(scriptId, output), "IPv4");
    }

    private static PortDetail sshPortWithWeakAlgorithms(Map<String, String> scriptOutputs) {
        return new PortDetail(22, "ssh", "OpenSSH", "6.6.1p1", scriptOutputs, "IPv4");
    }

    @Test
    void noOpenPorts_onlySummaryFindingWithZeroCount() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide("example.com", List.of());
        assertThat(findings).hasSize(1);
        RawFinding summary = findings.get(0);
        assertThat(summary.ruleId()).isEqualTo("NETWORK_FULL_PORT_SURFACE");
        assertThat(summary.severity().name()).isEqualTo("INFO");
        assertThat(summary.evidence()).containsEntry("openPortCount", 0);
    }

    @Test
    void adminDbPort_flaggedWithServiceEvidence() {
        List<RawFinding> findings =
                DeepPortScanDecisionLogic.decide("example.com", List.of(port(3306, "mysql", "MySQL", "8.0.34")));
        RawFinding finding = findings.stream()
                .filter(f -> f.ruleId().equals("PORT_UNEXPECTED_OPEN_ADMIN_SERVICE"))
                .findFirst()
                .orElseThrow();
        assertThat(finding.severity().name()).isEqualTo("HIGH");
        assertThat(finding.affectedAsset()).isEqualTo("example.com:3306");
        assertThat(finding.evidence()).containsEntry("product", "MySQL").containsEntry("version", "8.0.34");
        assertThat(finding.evidence()).containsEntry("addressFamilies", List.of("IPv4"));
        assertThat(finding.description()).contains("MySQL 8.0.34");
    }

    @Test
    void smbPort445_confirmed_flaggedAsSmbNetbiosExposed_notGenericAdminService() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide("example.com", List.of(smbPort(445, true)));
        RawFinding finding = findings.stream()
                .filter(f -> f.ruleId().equals("NETWORK_SMB_NETBIOS_EXPOSED"))
                .findFirst()
                .orElseThrow();
        assertThat(finding.severity().name()).isEqualTo("CRITICAL");
        assertThat(finding.affectedAsset()).isEqualTo("example.com:445");
        assertThat(finding.description()).contains("Samba 4.15.0");
        assertThat(finding.evidence()).containsEntry("protocolConfirmed", true);
        assertThat(findings).extracting(RawFinding::ruleId).doesNotContain("PORT_UNEXPECTED_OPEN_ADMIN_SERVICE");
    }

    @Test
    void smbPort445_unconfirmedProtocol_flaggedMediumUnconfirmed_notCritical() {
        // The deep-scan-layer equivalent of the live false positive this covers: naabu's bare TCP
        // connect, with zgrab2's generic banner probe never getting a positive ID (SMB/RPC don't
        // send an unprompted banner) and SmbRpcConfirmationProbe getting no valid reply either,
        // used to still be enough on its own for a CRITICAL finding.
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide("example.com", List.of(smbPort(445, false)));
        RawFinding finding = findings.stream()
                .filter(f -> f.ruleId().equals("NETWORK_SMB_NETBIOS_PORT_OPEN_UNCONFIRMED"))
                .findFirst()
                .orElseThrow();
        assertThat(finding.severity().name()).isEqualTo("MEDIUM");
        assertThat(finding.affectedAsset()).isEqualTo("example.com:445");
        assertThat(finding.evidence()).containsEntry("protocolConfirmed", false);
        assertThat(findings)
                .extracting(RawFinding::ruleId)
                .doesNotContain("NETWORK_SMB_NETBIOS_EXPOSED", "PORT_UNEXPECTED_OPEN_ADMIN_SERVICE");
    }

    @Test
    void memcachedPort11211_flaggedAsMemcachedExposed_notGenericAdminService() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com", List.of(port(11211, "memcache", "Memcached", "1.6.21")));
        RawFinding finding = findings.stream()
                .filter(f -> f.ruleId().equals("NETWORK_MEMCACHED_EXPOSED"))
                .findFirst()
                .orElseThrow();
        assertThat(finding.severity().name()).isEqualTo("CRITICAL");
        assertThat(finding.affectedAsset()).isEqualTo("example.com:11211");
        assertThat(finding.description()).contains("Memcached 1.6.21");
        assertThat(findings).extracting(RawFinding::ruleId).doesNotContain("PORT_UNEXPECTED_OPEN_ADMIN_SERVICE");
    }

    @Test
    void pop3Port_flaggedAsCleartextMailProtocolExposed() {
        List<RawFinding> findings =
                DeepPortScanDecisionLogic.decide("example.com", List.of(port(110, "pop3", "Dovecot", "2.3.19")));
        RawFinding finding = findings.stream()
                .filter(f -> f.ruleId().equals("NETWORK_CLEARTEXT_MAIL_PROTOCOL_EXPOSED"))
                .findFirst()
                .orElseThrow();
        assertThat(finding.severity().name()).isEqualTo("MEDIUM");
        assertThat(finding.affectedAsset()).isEqualTo("example.com:110");
        assertThat(finding.description()).contains("Dovecot 2.3.19");
    }

    @Test
    void unencryptedMgmtPort_flaggedWithServiceEvidence() {
        List<RawFinding> findings =
                DeepPortScanDecisionLogic.decide("example.com", List.of(port(21, "ftp", "vsftpd", "3.0.3")));
        RawFinding finding = findings.stream()
                .filter(f -> f.ruleId().equals("PORT_OPEN_UNENCRYPTED_MGMT"))
                .findFirst()
                .orElseThrow();
        assertThat(finding.severity().name()).isEqualTo("MEDIUM");
        assertThat(finding.evidence()).containsEntry("product", "vsftpd");
    }

    @Test
    void ftpAnonScript_flagsCriticalAnonymousFtpFinding() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com", List.of(portWithScript(21, "ftp-anon", "Anonymous FTP login allowed (FTP code 230)")));
        RawFinding finding = findings.stream()
                .filter(f -> f.ruleId().equals("NETWORK_ANONYMOUS_FTP"))
                .findFirst()
                .orElseThrow();
        assertThat(finding.severity().name()).isEqualTo("CRITICAL");
        assertThat(finding.description()).contains("Anonymous FTP login allowed (FTP code 230)");
        // Anonymous FTP is on an unencrypted-mgmt port too - both findings should fire.
        assertThat(findings.stream().map(RawFinding::ruleId))
                .contains("PORT_OPEN_UNENCRYPTED_MGMT", "NETWORK_ANONYMOUS_FTP", "NETWORK_FULL_PORT_SURFACE");
    }

    @Test
    void noFtpAnonScript_noAnonymousFtpFinding() {
        List<RawFinding> findings =
                DeepPortScanDecisionLogic.decide("example.com", List.of(portWithScript(443, "http-title", "Example")));
        assertThat(findings).extracting(RawFinding::ruleId).doesNotContain("NETWORK_ANONYMOUS_FTP");
    }

    @Test
    void sshWeakAlgorithmScriptOutputs_flagsHighSeverityFinding() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com",
                List.of(sshPortWithWeakAlgorithms(Map.of(
                        "ssh-weak-kex", "diffie-hellman-group1-sha1", "ssh-weak-hostkey", "ssh-rsa"))));
        RawFinding finding = findings.stream()
                .filter(f -> f.ruleId().equals("NETWORK_SSH_WEAK_ALGORITHM_SUPPORTED"))
                .findFirst()
                .orElseThrow();
        assertThat(finding.severity().name()).isEqualTo("HIGH");
        assertThat(finding.affectedAsset()).isEqualTo("example.com:22");
        assertThat(finding.evidence())
                .containsEntry("weakkexAlgorithms", "diffie-hellman-group1-sha1")
                .containsEntry("weakhostkeyAlgorithms", "ssh-rsa");
        assertThat(finding.description()).contains("diffie-hellman-group1-sha1").contains("ssh-rsa");
    }

    @Test
    void sshNoWeakAlgorithmScriptOutputs_noFinding() {
        List<RawFinding> findings =
                DeepPortScanDecisionLogic.decide("example.com", List.of(sshPortWithWeakAlgorithms(Map.of())));
        assertThat(findings).extracting(RawFinding::ruleId).doesNotContain("NETWORK_SSH_WEAK_ALGORITHM_SUPPORTED");
    }

    @Test
    void sshWeakAlgorithmScriptOutputsPresentButBlank_noFinding() {
        // DeepPortScanModule only ever puts a key in scriptOutputs when its weak list is non-empty,
        // but guard the blank-value case defensively too, same tolerant style as the rest of this class.
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com", List.of(sshPortWithWeakAlgorithms(Map.of("ssh-weak-kex", ""))));
        assertThat(findings).extracting(RawFinding::ruleId).doesNotContain("NETWORK_SSH_WEAK_ALGORITHM_SUPPORTED");
    }

    private static final String SSH_PQ_RULE = "NETWORK_SSH_NO_POST_QUANTUM_KEY_EXCHANGE";

    private static PortDetail sshPortWithKex(String kex, String family) {
        return new PortDetail(22, "ssh", "OpenSSH", "8.4p1", kex == null ? Map.of() : Map.of("ssh-kex", kex), family);
    }

    @Test
    void sshKexWithoutPostQuantum_flagsMediumFindingWithOfferedList() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com",
                List.of(sshPortWithKex(
                        "curve25519-sha256, curve25519-sha256@libssh.org, ecdh-sha2-nistp256, "
                                + "diffie-hellman-group14-sha256, kex-strict-s-v00@openssh.com",
                        "IPv4")));
        RawFinding finding = findings.stream()
                .filter(f -> f.ruleId().equals(SSH_PQ_RULE))
                .findFirst()
                .orElseThrow();
        assertThat(finding.severity().name()).isEqualTo("MEDIUM");
        assertThat(finding.affectedAsset()).isEqualTo("example.com:22");
        assertThat(finding.evidence()).containsEntry("port", 22).containsEntry("kexAlgorithms", List.of(
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "ecdh-sha2-nistp256",
                "diffie-hellman-group14-sha256",
                "kex-strict-s-v00@openssh.com"));
        assertThat(finding.description()).contains("curve25519-sha256");
    }

    @Test
    void sshKexWithPostQuantum_noFinding() {
        for (String pq : List.of(
                "mlkem768x25519-sha256",
                "sntrup761x25519-sha512",
                "sntrup761x25519-sha512@openssh.com",
                "MLKEM768X25519-SHA256")) {
            List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                    "example.com", List.of(sshPortWithKex("curve25519-sha256, " + pq + ", ecdh-sha2-nistp256", "IPv4")));
            assertThat(findings).extracting(RawFinding::ruleId).as(pq).doesNotContain(SSH_PQ_RULE);
        }
    }

    @Test
    void sshKexMissingOrBlank_noFinding() {
        for (String kex : java.util.Arrays.asList(null, "", "   ", " , ,")) {
            List<RawFinding> findings =
                    DeepPortScanDecisionLogic.decide("example.com", List.of(sshPortWithKex(kex, "IPv4")));
            assertThat(findings).extracting(RawFinding::ruleId).doesNotContain(SSH_PQ_RULE);
        }
    }

    @Test
    void sshKexOnBothFamilies_oneFinding() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com",
                List.of(sshPortWithKex("curve25519-sha256", "IPv4"), sshPortWithKex("curve25519-sha256", "IPv6")));
        assertThat(findings).extracting(RawFinding::ruleId).containsOnlyOnce(SSH_PQ_RULE);
    }

    @Test
    void sshKexHugeList_evidenceBounded_butWholeListEvaluated() {
        StringBuilder kex = new StringBuilder();
        for (int i = 0; i < 500; i++) {
            kex.append("kex-").append(i).append("@example.com, ");
        }
        List<RawFinding> flagged =
                DeepPortScanDecisionLogic.decide("example.com", List.of(sshPortWithKex(kex.toString(), "IPv4")));
        RawFinding finding = flagged.stream().filter(f -> f.ruleId().equals(SSH_PQ_RULE)).findFirst().orElseThrow();
        assertThat((List<?>) finding.evidence().get("kexAlgorithms")).hasSize(40);
        assertThat(finding.evidence()).containsEntry("kexAlgorithmCount", 500);

        List<RawFinding> pqAtTheEnd = DeepPortScanDecisionLogic.decide(
                "example.com", List.of(sshPortWithKex(kex + "mlkem768x25519-sha256", "IPv4")));
        assertThat(pqAtTheEnd).extracting(RawFinding::ruleId).doesNotContain(SSH_PQ_RULE);
    }

    @Test
    void sshKexInvalidNames_droppedFromEvidenceAndDescription_notTruncated() {
        String tooLong = "a".repeat(65);
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com",
                List.of(sshPortWithKex(
                        "curve25519-sha256, <script>alert(1)</script>, bad name, " + tooLong
                                + ", \u00e9cdh, ecdh-sha2-nistp256, x\ny",
                        "IPv4")));
        RawFinding finding = findings.stream().filter(f -> f.ruleId().equals(SSH_PQ_RULE)).findFirst().orElseThrow();
        assertThat(finding.evidence()).containsEntry("kexAlgorithms", List.of("curve25519-sha256", "ecdh-sha2-nistp256"));
        assertThat(finding.description())
                .doesNotContain("<script>")
                .doesNotContain("bad name")
                .doesNotContain("a".repeat(64))
                .doesNotContain("\n");
    }

    @Test
    void sshKexWithOnlyInvalidNames_noFinding() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com", List.of(sshPortWithKex("<b>x</b>, " + "a".repeat(65) + ", bad name", "IPv4")));
        assertThat(findings).extracting(RawFinding::ruleId).doesNotContain(SSH_PQ_RULE);
    }

    @Test
    void sshKexPqMarkerOnlyInsideAnInvalidName_doesNotCountAsPostQuantum() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com", List.of(sshPortWithKex("curve25519-sha256, mlkem768 fake name", "IPv4")));
        RawFinding finding = findings.stream().filter(f -> f.ruleId().equals(SSH_PQ_RULE)).findFirst().orElseThrow();
        assertThat(finding.evidence()).containsEntry("kexAlgorithms", List.of("curve25519-sha256"));
    }

    @Test
    void fullPortSurfaceSummary_alwaysIncludesExactOpenPortCountAndList() {
        List<RawFinding> findings =
                DeepPortScanDecisionLogic.decide("example.com", List.of(port(80), port(443), port(8080)));
        RawFinding summary = findings.stream()
                .filter(f -> f.ruleId().equals("NETWORK_FULL_PORT_SURFACE"))
                .findFirst()
                .orElseThrow();
        assertThat(summary.evidence()).containsEntry("openPortCount", 3);
        @SuppressWarnings("unchecked")
        List<Integer> ports = (List<Integer>) summary.evidence().get("ports");
        assertThat(ports).containsExactlyInAnyOrder(80, 443, 8080);
    }

    @Test
    void webPortsOnly_noAdminOrMgmtFindings_justSummary() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide("example.com", List.of(port(80), port(443)));
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).ruleId()).isEqualTo("NETWORK_FULL_PORT_SURFACE");
    }

    @Test
    void samePortOpenOnBothFamilies_singleFindingListingBoth() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com", List.of(port(3389, "IPv4"), port(3389, "IPv6")));
        List<RawFinding> adminFindings = findings.stream()
                .filter(f -> f.ruleId().equals("PORT_UNEXPECTED_OPEN_ADMIN_SERVICE"))
                .toList();
        assertThat(adminFindings).hasSize(1);
        assertThat(adminFindings.get(0).evidence()).containsEntry("addressFamilies", List.of("IPv4", "IPv6"));
        // The full-port-surface count is distinct ports, not one-per-family-entry.
        RawFinding summary = findings.stream()
                .filter(f -> f.ruleId().equals("NETWORK_FULL_PORT_SURFACE"))
                .findFirst()
                .orElseThrow();
        assertThat(summary.evidence()).containsEntry("openPortCount", 1);
    }

    @Test
    void portOpenOnlyOnIpv6_flaggedWithIpv6OnlyEvidence_thePreviouslyInvisibleCase() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide("example.com", List.of(port(6379, "IPv6")));
        RawFinding finding = findings.stream()
                .filter(f -> f.ruleId().equals("PORT_UNEXPECTED_OPEN_ADMIN_SERVICE"))
                .findFirst()
                .orElseThrow();
        assertThat(finding.evidence()).containsEntry("addressFamilies", List.of("IPv6"));
    }

    @Test
    void differentPortsOpenPerFamily_bothReportedSeparately() {
        List<RawFinding> findings =
                DeepPortScanDecisionLogic.decide("example.com", List.of(port(3306, "IPv4"), port(23, "IPv6")));
        assertThat(findings.stream().map(RawFinding::ruleId))
                .contains("PORT_UNEXPECTED_OPEN_ADMIN_SERVICE", "PORT_OPEN_UNENCRYPTED_MGMT");
    }

    /** The live incident this exists for, at the deep-scan layer: joinbeta.example.co.uk/pioneers.example.co.uk
     * both showed every one of these 9 ports open at once with zero real service identification behind any of them. */
    @Test
    void allNineAdminPortsOpen_oneSinglePromiscuousFinding_notNineIndividualOnes() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "joinbeta.example.co.uk",
                List.of(
                        port(3389), port(3306), port(5432), port(27017), port(6379),
                        port(1433), port(1521), port(5900), port(5984)));
        assertThat(findings.stream().map(RawFinding::ruleId))
                .contains("NETWORK_PROMISCUOUS_PORT_RESPONSE")
                .doesNotContain("PORT_UNEXPECTED_OPEN_ADMIN_SERVICE");
        RawFinding promiscuous = findings.stream()
                .filter(f -> f.ruleId().equals("NETWORK_PROMISCUOUS_PORT_RESPONSE"))
                .findFirst()
                .orElseThrow();
        assertThat(promiscuous.severity().name()).isEqualTo("INFO");
    }

    /** Even with real product/version identification, the promiscuous pattern still wins - that many
     * unrelated vendor protocols "identifying" at once is itself the implausible signal. */
    @Test
    void allNineAdminPortsOpenWithServiceEvidence_stillOnePromiscuousFinding() {
        List<RawFinding> findings = DeepPortScanDecisionLogic.decide(
                "example.com",
                List.of(
                        port(3389, "rdp", "Windows RDP", null), port(3306, "mysql", "MySQL", "8.0"),
                        port(5432, "postgresql", "PostgreSQL", "14"), port(27017, "mongodb", "MongoDB", null),
                        port(6379, "redis", "Redis", null), port(1433, "mssql", "MSSQL", null),
                        port(1521, "oracle", "Oracle", null), port(5900, "vnc", "VNC", null),
                        port(5984, "couchdb", "CouchDB", null)));
        assertThat(findings.stream().map(RawFinding::ruleId))
                .contains("NETWORK_PROMISCUOUS_PORT_RESPONSE")
                .doesNotContain("PORT_UNEXPECTED_OPEN_ADMIN_SERVICE");
    }

    private static final List<PortDetail> CATCH_ALL_ADMIN_PORTS =
            List.of(port(135), port(1433), port(1521), port(3306), port(5432), port(6379), port(27017));

    private static List<String> ruleIdsWith(PortDetail... extra) {
        List<PortDetail> ports = new java.util.ArrayList<>(CATCH_ALL_ADMIN_PORTS);
        ports.addAll(List.of(extra));
        return DeepPortScanDecisionLogic.decide("edge.example.com", ports).stream()
                .map(RawFinding::ruleId)
                .toList();
    }

    /** Found in prod: catch-all edges answered on 21/23/110/143 with no greeting at all. */
    @Test
    void promiscuousHost_unidentifiedFtpTelnetAndMailPorts_notReported() {
        assertThat(ruleIdsWith(port(21), port(23), port(110), port(143)))
                .contains("NETWORK_PROMISCUOUS_PORT_RESPONSE")
                .doesNotContain("PORT_OPEN_UNENCRYPTED_MGMT", "NETWORK_CLEARTEXT_MAIL_PROTOCOL_EXPOSED");
    }

    /** A greeting that identifies the protocol proves a real listener even behind a catch-all edge. */
    @Test
    void promiscuousHost_bannerIdentifiedFtpAndPop3_stillReported() {
        assertThat(ruleIdsWith(port(21, "ftp", "220 ProFTPD Server", null), port(110, "pop3", "+OK Dovecot ready.", null)))
                .contains("PORT_OPEN_UNENCRYPTED_MGMT", "NETWORK_CLEARTEXT_MAIL_PROTOCOL_EXPOSED");
    }

    /** The banner must match the port's own protocol family: SSH answering on 143 is not IMAP. */
    @Test
    void promiscuousHost_bannerForADifferentProtocol_notReported() {
        assertThat(ruleIdsWith(port(143, "ssh", "SSH-2.0-OpenSSH_9.6", "9.6"), port(21, "http", "nginx", null)))
                .doesNotContain("PORT_OPEN_UNENCRYPTED_MGMT", "NETWORK_CLEARTEXT_MAIL_PROTOCOL_EXPOSED");
    }

    @Test
    void notPromiscuous_unidentifiedFtpAndImapPorts_stillReported() {
        List<String> ids = DeepPortScanDecisionLogic.decide("example.com", List.of(port(21), port(143))).stream()
                .map(RawFinding::ruleId)
                .toList();
        assertThat(ids).contains("PORT_OPEN_UNENCRYPTED_MGMT", "NETWORK_CLEARTEXT_MAIL_PROTOCOL_EXPOSED");
    }

    @Test
    void fullPortSurfaceSummary_statesWhatWasActuallyCovered() {
        var coverage = new DeepPortScanDecisionLogic.ScanCoverage("1-65535", List.of("IPv4"), List.of("IPv6"), "tcp-connect");

        RawFinding summary = DeepPortScanDecisionLogic.decide("example.com", List.of(port(443)), coverage).stream()
                .filter(f -> f.ruleId().equals("NETWORK_FULL_PORT_SURFACE"))
                .findFirst()
                .orElseThrow();

        assertThat(summary.evidence())
                .containsEntry("portRangeScanned", "1-65535")
                .containsEntry("addressFamiliesScanned", List.of("IPv4"))
                .containsEntry("addressFamiliesNotScanned", List.of("IPv6"))
                .containsEntry("scanMethod", "tcp-connect");
        assertThat(summary.description())
                .contains("TCP ports 1-65535 over IPv4 found 1 open port(s)")
                .contains("IPv6 was not scanned");
    }

    @Test
    void acceptEverythingFamily_summaryOnlyWithEnumeratedFamilyStillListed() {
        var coverage = new DeepPortScanDecisionLogic.ScanCoverage(
                "1-65535", List.of("IPv4", "IPv6"), List.of(), "tcp-connect", Map.of("IPv4", 530));

        List<RawFinding> findings = DeepPortScanDecisionLogic.decide("example.com", List.of(port(443, "IPv6")), coverage);

        RawFinding summary = findings.stream()
                .filter(f -> f.ruleId().equals("NETWORK_FULL_PORT_SURFACE"))
                .findFirst()
                .orElseThrow();
        assertThat(summary.evidence())
                .containsEntry("portSurfaceEnumerable", false)
                .containsEntry("ports", List.of(443))
                .containsEntry("acceptsConnectionsOnEveryPort", List.of("IPv4"));
        assertThat(summary.description())
                .contains("Over IPv4 this host accepted a TCP connection on 530 ports")
                .contains("Over IPv6, TCP ports 1-65535 were scanned and 1 found open.");
    }
}
