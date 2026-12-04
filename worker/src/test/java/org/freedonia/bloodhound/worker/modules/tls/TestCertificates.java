package org.freedonia.bloodhound.worker.modules.tls;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPublicKeySpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import javax.security.auth.x500.X500Principal;
import sun.security.util.DerValue;
import sun.security.util.ObjectIdentifier;
import sun.security.x509.AVA;
import sun.security.x509.AlgorithmId;
import sun.security.x509.BasicConstraintsExtension;
import sun.security.x509.CertificateAlgorithmId;
import sun.security.x509.CertificateExtensions;
import sun.security.x509.CertificateSerialNumber;
import sun.security.x509.CertificateValidity;
import sun.security.x509.CertificateVersion;
import sun.security.x509.CertificateX509Key;
import sun.security.x509.KeyUsageExtension;
import sun.security.x509.RDN;
import sun.security.x509.X500Name;
import sun.security.x509.X509CertImpl;
import sun.security.x509.X509CertInfo;

/**
 * Certificates built in the test with the JDK's own X.509 classes, the same way the rule
 * integration suite's CertMaterial does (needs the test source set's --add-exports).
 */
final class TestCertificates {

    private TestCertificates() {}

    static KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, new SecureRandom());
        return generator.generateKeyPair();
    }

    /** secp256r1 or secp384r1 - curves this JDK can generate keys on. */
    static KeyPair ec(String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve), new SecureRandom());
        return generator.generateKeyPair();
    }

    static ECParameterSpec curveParameters(String curve) throws Exception {
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec(curve));
        return params.getParameterSpec(ECParameterSpec.class);
    }

    /**
     * A public key on a curve this JDK knows but can no longer generate keys on (secp256k1,
     * brainpoolP256r1): the curve's base point is a valid public point. Good enough to sit in a
     * certificate's subject key; nothing ever signs with it.
     */
    static PublicKey publicKeyOn(String curve) throws Exception {
        ECParameterSpec spec = curveParameters(curve);
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(spec.getGenerator(), spec));
    }

    /**
     * A subject with one CN attribute holding exactly this text as a UTF8String - for text
     * (control characters) that X500Principal's string parser refuses.
     */
    static X500Principal rawCommonName(String cn) throws Exception {
        AVA ava = new AVA(ObjectIdentifier.of("2.5.4.3"), new DerValue(DerValue.tag_UTF8String, cn));
        return new X500Name(new RDN[] {new RDN(new AVA[] {ava})}).asX500Principal();
    }

    static X509Certificate certificate(
            String subjectDn, String issuerDn, PublicKey subjectKey, PrivateKey issuerKey, boolean ca) throws Exception {
        return certificate(new X500Principal(subjectDn), new X500Principal(issuerDn), subjectKey, issuerKey, ca);
    }

    static X509Certificate certificate(
            X500Principal subject, X500Principal issuer, PublicKey subjectKey, PrivateKey issuerKey, boolean ca)
            throws Exception {
        String sigAlg = "EC".equals(issuerKey.getAlgorithm()) ? "SHA384withECDSA" : "SHA256withRSA";
        Instant now = Instant.now();
        X509CertInfo info = new X509CertInfo();
        info.setVersion(new CertificateVersion(CertificateVersion.V3));
        info.setSerialNumber(new CertificateSerialNumber(new BigInteger(64, new SecureRandom())));
        info.setSubject(new X500Name(subject.getEncoded()));
        info.setIssuer(new X500Name(issuer.getEncoded()));
        info.setValidity(new CertificateValidity(
                Date.from(now.minus(1, ChronoUnit.DAYS)), Date.from(now.plus(365, ChronoUnit.DAYS))));
        info.setKey(new CertificateX509Key(subjectKey));
        info.setAlgorithmId(new CertificateAlgorithmId(AlgorithmId.get(sigAlg)));
        CertificateExtensions extensions = new CertificateExtensions();
        extensions.setExtension(
                BasicConstraintsExtension.NAME, new BasicConstraintsExtension(Boolean.TRUE, ca, ca ? 1 : -1));
        boolean[] usage = new boolean[9];
        if (ca) {
            usage[5] = true; // keyCertSign
        } else {
            usage[0] = true; // digitalSignature
        }
        extensions.setExtension(KeyUsageExtension.NAME, new KeyUsageExtension(usage));
        info.setExtensions(extensions);
        return X509CertImpl.newSigned(info, issuerKey, sigAlg);
    }
}
