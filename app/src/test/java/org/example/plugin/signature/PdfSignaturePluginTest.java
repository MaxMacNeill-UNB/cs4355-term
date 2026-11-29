package org.example.plugin.signature;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureInterface;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.Store;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Calendar;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PdfSignaturePluginTest {

    private static final Path SIGNED_SAMPLE_PDF = Path.of(
            "src", "test", "java", "org", "example", "plugin", "signature", "digital signature.pdf"
    );

    private final PdfSignaturePlugin plugin = new PdfSignaturePlugin();

    @BeforeAll
    static void registerProvider() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    void pluginNameIsPdf() {
        assertEquals("pdf", plugin.getPluginName());
    }

    @Test
    void verifiesRealSignedPdfWithExtractedRootCertificate(@TempDir Path tempDir) throws Exception {
        byte[] pdfBytes = Files.readAllBytes(SIGNED_SAMPLE_PDF);
        X509Certificate rootCert = extractEmbeddedRootCert(pdfBytes);

        // PEM via file:// URI
        Path rootPem = tempDir.resolve("adobe-root.pem");
        Files.writeString(rootPem, toPem("CERTIFICATE", rootCert.getEncoded()), StandardCharsets.UTF_8);

        SignaturePlugin.VerificationResult uriResult = plugin.verify(pdfBytes, rootPem.toUri().toString());
        assertTrue(uriResult.valid(), "Expected valid signature, got: " + uriResult.message());
        assertTrue(uriResult.signerInfo().contains("John B Harris"),
                "Unexpected signerInfo: " + uriResult.signerInfo());
        assertFalse(uriResult.message().isBlank());

        // Plain filesystem path
        SignaturePlugin.VerificationResult plainPathResult = plugin.verify(pdfBytes, rootPem.toString());
        assertTrue(plainPathResult.valid(), "Expected valid signature via plain path");

        // DER certificate format
        Path rootDer = tempDir.resolve("adobe-root.der");
        Files.write(rootDer, rootCert.getEncoded());
        SignaturePlugin.VerificationResult derResult = plugin.verify(pdfBytes, rootDer.toUri().toString());
        assertTrue(derResult.valid(), "Expected valid signature via DER cert");
    }

    @Test
    void verifiesRealSignedPdfWithPinnedLeafCertAndBarePublicKey(@TempDir Path tempDir) throws Exception {
        byte[] pdfBytes = Files.readAllBytes(SIGNED_SAMPLE_PDF);
        X509Certificate leafCert = extractEmbeddedLeafCert(pdfBytes);

        Path leafPem = tempDir.resolve("leaf.pem");
        Files.writeString(leafPem, toPem("CERTIFICATE", leafCert.getEncoded()), StandardCharsets.UTF_8);
        SignaturePlugin.VerificationResult leafResult = plugin.verify(pdfBytes, leafPem.toUri().toString());
        assertTrue(leafResult.valid(), "Expected valid signature with pinned leaf cert: " + leafResult.message());

        Path pubKeyPem = tempDir.resolve("leaf-pub.pem");
        Files.writeString(pubKeyPem, toPem("PUBLIC KEY", leafCert.getPublicKey().getEncoded()), StandardCharsets.UTF_8);
        SignaturePlugin.VerificationResult pubPemResult = plugin.verify(pdfBytes, pubKeyPem.toUri().toString());
        assertTrue(pubPemResult.valid(), "Expected valid signature with PEM public key: " + pubPemResult.message());

        Path pubKeyDer = tempDir.resolve("leaf-pub.der");
        Files.write(pubKeyDer, leafCert.getPublicKey().getEncoded());
        SignaturePlugin.VerificationResult pubDerResult = plugin.verify(pdfBytes, pubKeyDer.toUri().toString());
        assertTrue(pubDerResult.valid(), "Expected valid signature with DER public key: " + pubDerResult.message());
    }

    @Test
    void rejectsRealSignedPdfWhenTrustSourceIsUnrelatedRoot(@TempDir Path tempDir) throws Exception {
        byte[] pdfBytes = Files.readAllBytes(SIGNED_SAMPLE_PDF);

        KeyPair untrustedKp = generateRsaKeyPair();
        X509Certificate untrustedRoot = generateCaCert(
                "CN=Untrusted Test CA",
                untrustedKp,
                Date.from(Instant.now().minus(3650, ChronoUnit.DAYS)),
                Date.from(Instant.now().plus(3650, ChronoUnit.DAYS))
        );

        Path untrustedPem = tempDir.resolve("untrusted-root.pem");
        Files.writeString(untrustedPem, toPem("CERTIFICATE", untrustedRoot.getEncoded()), StandardCharsets.UTF_8);

        SignaturePlugin.VerificationResult result = plugin.verify(pdfBytes, untrustedPem.toUri().toString());
        assertFalse(result.valid(), "Signature must not be trusted when external root does not match");
        assertTrue(result.signerInfo().contains("John B Harris"));
        assertTrue(result.message().toLowerCase().contains("not trusted"),
                "Unexpected failure message: " + result.message());
    }

    @Test
    void rejectsTamperedSignedPdf(@TempDir Path tempDir) throws Exception {
        byte[] pdfBytes = Files.readAllBytes(SIGNED_SAMPLE_PDF);
        X509Certificate rootCert = extractEmbeddedRootCert(pdfBytes);

        Path rootPem = tempDir.resolve("adobe-root.pem");
        Files.writeString(rootPem, toPem("CERTIFICATE", rootCert.getEncoded()), StandardCharsets.UTF_8);

        // Flip a byte inside a comment/content area covered by ByteRange[0..227012]
        byte[] tampered = pdfBytes.clone();
        tampered[20] ^= 0x01;

        SignaturePlugin.VerificationResult result = plugin.verify(tampered, rootPem.toUri().toString());
        assertFalse(result.valid(), "Tampered PDF must fail signature verification");
        assertTrue(result.message().toLowerCase().contains("verification failed"),
                "Unexpected failure message: " + result.message());
    }

    @Test
    void rejectsSignedPdfWithTrailingAppendedBytes(@TempDir Path tempDir) throws Exception {
        byte[] pdfBytes = Files.readAllBytes(SIGNED_SAMPLE_PDF);
        X509Certificate rootCert = extractEmbeddedRootCert(pdfBytes);

        Path rootPem = tempDir.resolve("adobe-root.pem");
        Files.writeString(rootPem, toPem("CERTIFICATE", rootCert.getEncoded()), StandardCharsets.UTF_8);

        byte[] trailing = "\n% unauthorized trailing modification\n".getBytes(StandardCharsets.UTF_8);
        byte[] appended = new byte[pdfBytes.length + trailing.length];
        System.arraycopy(pdfBytes, 0, appended, 0, pdfBytes.length);
        System.arraycopy(trailing, 0, appended, pdfBytes.length, trailing.length);

        SignaturePlugin.VerificationResult result = plugin.verify(appended, rootPem.toUri().toString());
        assertFalse(result.valid(), "PDF with trailing bytes after signature must be rejected");
        assertTrue(result.message().toLowerCase().contains("entire document"),
                "Unexpected failure message: " + result.message());
    }

    @Test
    void rejectsUnsignedPdf(@TempDir Path tempDir) throws Exception {
        byte[] unsignedPdf = createBlankPdf();

        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateCaCert(
                "CN=Test CA",
                kp,
                Date.from(Instant.now().minus(1, ChronoUnit.DAYS)),
                Date.from(Instant.now().plus(365, ChronoUnit.DAYS))
        );
        Path caPem = tempDir.resolve("ca.pem");
        Files.writeString(caPem, toPem("CERTIFICATE", cert.getEncoded()), StandardCharsets.UTF_8);

        SignaturePlugin.VerificationResult result = plugin.verify(unsignedPdf, caPem.toUri().toString());
        assertFalse(result.valid());
        assertTrue(result.message().toLowerCase().contains("no digital signatures"));
    }

    @Test
    void verifiesFreshCaSignedPdfAndRejectsExpiredSignerCert(@TempDir Path tempDir) throws Exception {
        Instant now = Instant.now();
        KeyPair caKp = generateRsaKeyPair();
        X509Certificate caCert = generateCaCert(
                "CN=Custom Root CA",
                caKp,
                Date.from(now.minus(30, ChronoUnit.DAYS)),
                Date.from(now.plus(365, ChronoUnit.DAYS))
        );
        Path caPem = tempDir.resolve("custom-ca.pem");
        Files.writeString(caPem, toPem("CERTIFICATE", caCert.getEncoded()), StandardCharsets.UTF_8);

        // 1. Valid signer cert
        KeyPair signerKp = generateRsaKeyPair();
        X509Certificate validSignerCert = generateLeafCert(
                "CN=Valid Signer",
                signerKp.getPublic(),
                caCert,
                caKp.getPrivate(),
                Date.from(now.minus(1, ChronoUnit.DAYS)),
                Date.from(now.plus(30, ChronoUnit.DAYS))
        );
        byte[] validSignedPdf = signPdf(createBlankPdf(), signerKp.getPrivate(), List.of(validSignerCert, caCert));

        SignaturePlugin.VerificationResult validResult = plugin.verify(validSignedPdf, caPem.toUri().toString());
        assertTrue(validResult.valid(), "Expected fresh CA-signed PDF to verify: " + validResult.message());
        assertTrue(validResult.signerInfo().contains("Valid Signer"));

        // 2. Expired signer cert at signing time
        KeyPair expiredKp = generateRsaKeyPair();
        X509Certificate expiredSignerCert = generateLeafCert(
                "CN=Expired Signer",
                expiredKp.getPublic(),
                caCert,
                caKp.getPrivate(),
                Date.from(now.minus(20, ChronoUnit.DAYS)),
                Date.from(now.minus(1, ChronoUnit.DAYS))
        );
        byte[] expiredSignedPdf = signPdf(createBlankPdf(), expiredKp.getPrivate(), List.of(expiredSignerCert, caCert));

        SignaturePlugin.VerificationResult expiredResult = plugin.verify(expiredSignedPdf, caPem.toUri().toString());
        assertFalse(expiredResult.valid(), "PDF signed with an already-expired cert must be rejected");
        assertTrue(expiredResult.message().toLowerCase().contains("expired"),
                "Unexpected failure message: " + expiredResult.message());
    }

    @Test
    void validatesArgumentsAndThrowsOnUnreadableInputs(@TempDir Path tempDir) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateCaCert(
                "CN=Test CA",
                kp,
                Date.from(Instant.now().minus(1, ChronoUnit.DAYS)),
                Date.from(Instant.now().plus(365, ChronoUnit.DAYS))
        );
        Path caPem = tempDir.resolve("ca.pem");
        Files.writeString(caPem, toPem("CERTIFICATE", cert.getEncoded()), StandardCharsets.UTF_8);

        // Null / blank arguments
        assertThrows(IllegalArgumentException.class, () -> plugin.verify(null, caPem.toUri().toString()));
        assertThrows(IllegalArgumentException.class, () -> plugin.verify(new byte[]{1, 2, 3}, null));
        assertThrows(IllegalArgumentException.class, () -> plugin.verify(new byte[]{1, 2, 3}, "   "));

        // Empty content or non-PDF bytes
        assertThrows(IOException.class, () -> plugin.verify(new byte[0], caPem.toUri().toString()));
        assertThrows(IOException.class, () ->
                plugin.verify("not a pdf document".getBytes(StandardCharsets.UTF_8), caPem.toUri().toString()));

        // Missing or invalid key file
        byte[] blankPdf = createBlankPdf();
        Path missingKey = tempDir.resolve("does-not-exist.pem");
        assertThrows(IOException.class, () -> plugin.verify(blankPdf, missingKey.toUri().toString()));

        Path invalidKey = tempDir.resolve("garbage.pem");
        Files.writeString(invalidKey, "not a certificate or key", StandardCharsets.UTF_8);
        assertThrows(IOException.class, () -> plugin.verify(blankPdf, invalidKey.toUri().toString()));
    }

    // ---- Test helpers ----

    private static X509Certificate extractEmbeddedRootCert(byte[] pdfBytes) throws Exception {
        List<X509Certificate> certs = extractAllEmbeddedCerts(pdfBytes);
        for (X509Certificate cert : certs) {
            if (cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal())) {
                return cert;
            }
        }
        throw new IllegalStateException("No self-issued root certificate found in sample PDF");
    }

    private static X509Certificate extractEmbeddedLeafCert(byte[] pdfBytes) throws Exception {
        List<X509Certificate> certs = extractAllEmbeddedCerts(pdfBytes);
        for (X509Certificate cert : certs) {
            if (cert.getBasicConstraints() < 0) {
                return cert;
            }
        }
        throw new IllegalStateException("No leaf certificate found in sample PDF");
    }

    private static List<X509Certificate> extractAllEmbeddedCerts(byte[] pdfBytes) throws Exception {
        try (PDDocument doc = Loader.loadPDF(pdfBytes)) {
            PDSignature sig = doc.getSignatureDictionaries().get(0);
            CMSSignedData cms = new CMSSignedData(
                    new CMSProcessableByteArray(sig.getSignedContent(pdfBytes)),
                    sig.getContents(pdfBytes)
            );
            Store<X509CertificateHolder> store = cms.getCertificates();
            JcaX509CertificateConverter converter = new JcaX509CertificateConverter()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME);
            List<X509Certificate> result = new ArrayList<>();
            for (X509CertificateHolder holder : store.getMatches(null)) {
                result.add(converter.getCertificate(holder));
            }
            return result;
        }
    }

    private static byte[] createBlankPdf() throws IOException {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            doc.addPage(new PDPage());
            doc.save(out);
            return out.toByteArray();
        }
    }

    private static byte[] signPdf(byte[] inputPdf, PrivateKey privateKey, List<X509Certificate> certChain)
            throws Exception {
        try (PDDocument doc = Loader.loadPDF(inputPdf); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            PDSignature signature = new PDSignature();
            signature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
            signature.setSubFilter(PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED);
            signature.setName(certChain.get(0).getSubjectX500Principal().getName());
            signature.setSignDate(Calendar.getInstance());

            SignatureInterface signer = contentStream -> {
                try {
                    byte[] data = contentStream.readAllBytes();
                    CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
                    ContentSigner contentSigner = new JcaContentSignerBuilder("SHA256withRSA")
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                            .build(privateKey);
                    gen.addSignerInfoGenerator(
                            new JcaSignerInfoGeneratorBuilder(
                                    new JcaDigestCalculatorProviderBuilder()
                                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                                            .build()
                            ).build(contentSigner, certChain.get(0))
                    );
                    gen.addCertificates(new JcaCertStore(certChain));
                    CMSSignedData signedData = gen.generate(new CMSProcessableByteArray(data), false);
                    return signedData.getEncoded();
                } catch (Exception e) {
                    throw new IOException("Failed to sign test PDF", e);
                }
            };

            doc.addSignature(signature, signer);
            doc.saveIncremental(out);
            return out.toByteArray();
        }
    }

    private static KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME);
        gen.initialize(2048);
        return gen.generateKeyPair();
    }

    private static X509Certificate generateCaCert(String dn, KeyPair kp, Date notBefore, Date notAfter)
            throws Exception {
        X500Name name = new X500Name(dn);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name, BigInteger.valueOf(System.nanoTime()), notBefore, notAfter, name, kp.getPublic()
        );
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(kp.getPrivate());
        return new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(builder.build(signer));
    }

    private static X509Certificate generateLeafCert(
            String dn,
            PublicKey publicKey,
            X509Certificate issuerCert,
            PrivateKey issuerKey,
            Date notBefore,
            Date notAfter
    ) throws Exception {
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                new X500Name(issuerCert.getSubjectX500Principal().getName()),
                BigInteger.valueOf(System.nanoTime()),
                notBefore,
                notAfter,
                new X500Name(dn),
                publicKey
        );
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(issuerKey);
        return new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(builder.build(signer));
    }

    private static String toPem(String type, byte[] derBytes) {
        String base64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(derBytes);
        return "-----BEGIN " + type + "-----\n" + base64 + "\n-----END " + type + "-----\n";
    }
}
