// Writes a PKCS#12 keystore the way the mendelson station imports it at
// first start (password "test", which keytool refuses as too short): one
// fresh RSA-3072 key with a self-signed certificate valid for two days
// (not a CA, digital signature and key encipherment, and the common name as
// its DNS name when it is a host name), plus trusted certificate entries.
// Writes the new certificate as DER beside the keystore (out.p12.der) and
// prints its SHA-1 fingerprint in mendelson's notation (AA:BB:...).
//
// Usage: FreightctlPeerKeystore out.p12 keyAlias commonName [trustedAlias trusted.der]...
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

public class FreightctlPeerKeystore {
    public static void main(String[] args) throws Exception {
        if (args.length < 3 || args.length % 2 == 0) {
            throw new IllegalArgumentException("usage: out.p12 keyAlias commonName [trustedAlias trusted.der]...");
        }
        char[] password = "test".toCharArray();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair pair = generator.generateKeyPair();
        X500Name name = new X500Name("CN=" + args[2]);
        long now = System.currentTimeMillis();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(now), new Date(now - 3_600_000L),
                new Date(now + 2 * 86_400_000L), name, pair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        if (args[2].contains(".")) {
            builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.dNSName, args[2])));
        }
        X509Certificate certificate = new JcaX509CertificateConverter()
                .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(pair.getPrivate())));
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry(args[1], pair.getPrivate(), password, new Certificate[] {certificate});
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        for (int i = 3; i + 1 < args.length; i += 2) {
            try (InputStream in = new FileInputStream(args[i + 1])) {
                store.setCertificateEntry(args[i], factory.generateCertificate(in));
            }
        }
        try (OutputStream out = new FileOutputStream(args[0])) {
            store.store(out, password);
        }
        try (OutputStream out = new FileOutputStream(args[0] + ".der")) {
            out.write(certificate.getEncoded());
        }
        byte[] digest = MessageDigest.getInstance("SHA-1").digest(certificate.getEncoded());
        StringBuilder fingerprint = new StringBuilder();
        for (int i = 0; i < digest.length; i++) {
            if (i > 0) {
                fingerprint.append(':');
            }
            fingerprint.append(String.format("%02X", digest[i]));
        }
        System.out.println(fingerprint);
    }
}
