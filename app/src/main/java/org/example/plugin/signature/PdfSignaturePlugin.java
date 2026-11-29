package org.example.plugin.signature;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSVerifierCertificateNotValidException;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.util.Store;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * {@link SignaturePlugin} implementation for embedded PDF digital signature verification
 * ({@code plugin: "pdf"}).
 *
 * <p>Validates embedded CMS/PKCS#7 signatures ({@code adbe.pkcs7.detached},
 * {@code ETSI.CAdES.detached}, {@code adbe.pkcs7.sha1}) including whole-document byte-range
 * coverage, cryptographic integrity, certificate validity at signing time, and trust-chain
 * anchoring against an externally supplied certificate or public key.
 */
public class PdfSignaturePlugin implements SignaturePlugin {

    private static final String FILE_URI_PREFIX = "file://";
    private static final int MAX_CERT_CHAIN_DEPTH = 10;
    private static final int KEY_USAGE_KEY_CERT_SIGN = 5;

    private static final String SUBFILTER_PKCS7_DETACHED = "adbe.pkcs7.detached";
    private static final String SUBFILTER_CADES_DETACHED = "ETSI.CAdES.detached";
    private static final String SUBFILTER_PKCS7_SHA1 = "adbe.pkcs7.sha1";

    static {
        ensureBouncyCastleProvider();
    }

    @Override
    public String getPluginName() {
        return "pdf";
    }

    @Override
    public VerificationResult verify(byte[] content, String publicKeyPath) throws IOException {
        if (content == null) {
            throw new IllegalArgumentException("PDF content must not be null");
        }
        if (publicKeyPath == null || publicKeyPath.isBlank()) {
            throw new IllegalArgumentException("Public key path must not be null or blank");
        }
        if (content.length == 0) {
            throw new IOException("PDF content is empty");
        }

        TrustSource trustSource = loadTrustSource(publicKeyPath);

        try (PDDocument document = Loader.loadPDF(content)) {
            List<PDSignature> signatures = document.getSignatureDictionaries();
            if (signatures.isEmpty()) {
                return new VerificationResult(false, "", "PDF contains no digital signatures");
            }

            Set<String> verifiedSigners = new LinkedHashSet<>();
            int maxByteRangeEnd = 0;

            for (PDSignature signature : signatures) {
                int[] byteRange = signature.getByteRange();
                if (!isValidByteRange(byteRange, content.length)) {
                    return new VerificationResult(false, "", "PDF signature has an invalid ByteRange");
                }
                int rangeEnd = byteRange[2] + byteRange[3];
                if (rangeEnd > maxByteRangeEnd) {
                    maxByteRangeEnd = rangeEnd;
                }

                VerificationResult singleResult = verifySingleSignature(content, signature, trustSource);
                if (!singleResult.valid()) {
                    return singleResult;
                }
                if (singleResult.signerInfo() != null && !singleResult.signerInfo().isEmpty()) {
                    verifiedSigners.add(singleResult.signerInfo());
                }
            }

            String signerSummary = String.join("; ", verifiedSigners);
            if (maxByteRangeEnd < content.length) {
                return new VerificationResult(
                        false,
                        signerSummary,
                        "PDF signature does not cover the entire document (trailing modifications detected)"
                );
            }

            String message = signatures.size() == 1
                    ? "Valid PDF digital signature"
                    : "Valid PDF digital signatures (" + signatures.size() + " verified)";
            return new VerificationResult(true, signerSummary, message);
        }
    }

    private VerificationResult verifySingleSignature(
            byte[] pdfBytes,
            PDSignature signature,
            TrustSource trustSource
    ) throws IOException {
        String subFilter = signature.getSubFilter();
        if (subFilter == null || subFilter.isBlank()) {
            return new VerificationResult(false, "", "PDF signature is missing SubFilter");
        }

        byte[] cmsBytes = signature.getContents(pdfBytes);
        if (cmsBytes == null || cmsBytes.length == 0) {
            return new VerificationResult(false, "", "PDF signature has empty Contents");
        }
        byte[] signedContent = signature.getSignedContent(pdfBytes);

        CMSSignedData cmsSignedData;
        try {
            if (SUBFILTER_PKCS7_DETACHED.equals(subFilter) || SUBFILTER_CADES_DETACHED.equals(subFilter)) {
                cmsSignedData = new CMSSignedData(new CMSProcessableByteArray(signedContent), cmsBytes);
            } else if (SUBFILTER_PKCS7_SHA1.equals(subFilter)) {
                cmsSignedData = new CMSSignedData(cmsBytes);
                if (!verifyEncapsulatedSha1Digest(cmsSignedData, signedContent)) {
                    return new VerificationResult(false, "", "PDF SHA-1 digest does not match signed content");
                }
            } else {
                return new VerificationResult(false, "", "Unsupported PDF signature SubFilter: " + subFilter);
            }
        } catch (CMSException e) {
            return new VerificationResult(false, "", "Failed to parse CMS/PKCS#7 signature: " + e.getMessage());
        }

        Store<X509CertificateHolder> embeddedCertStore = cmsSignedData.getCertificates();
        List<X509Certificate> embeddedCerts = extractCertificates(embeddedCertStore);
        SignerInformationStore signerStore = cmsSignedData.getSignerInfos();
        Collection<SignerInformation> signers = signerStore.getSigners();
        if (signers.isEmpty()) {
            return new VerificationResult(false, "", "PDF signature contains no signer information");
        }

        Set<String> signerNames = new LinkedHashSet<>();
        for (SignerInformation signerInfo : signers) {
            X509Certificate signerCert = findSignerCertificate(signerInfo, embeddedCertStore, trustSource);
            if (signerCert == null) {
                return new VerificationResult(false, "", "Signer certificate not found in signature or trust source");
            }

            String signerSubject = signerCert.getSubjectX500Principal().getName();
            signerNames.add(signerSubject);

            boolean cryptoValid;
            try {
                cryptoValid = signerInfo.verify(
                        new JcaSimpleSignerInfoVerifierBuilder()
                                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                                .build(signerCert)
                );
            } catch (CMSVerifierCertificateNotValidException e) {
                return new VerificationResult(
                        false,
                        signerSubject,
                        "Signer certificate was expired or not yet valid at signing time"
                );
            } catch (CMSException | OperatorCreationException e) {
                return new VerificationResult(
                        false,
                        signerSubject,
                        "Cryptographic signature verification failed: " + e.getMessage()
                );
            }

            if (!cryptoValid) {
                return new VerificationResult(
                        false,
                        signerSubject,
                        "Cryptographic signature verification failed (document may have been modified)"
                );
            }

            Date verificationDate = resolveVerificationDate(signerInfo, signature);
            ChainCheckResult chainResult = verifyTrustChain(signerCert, embeddedCerts, trustSource, verificationDate);
            if (!chainResult.trusted()) {
                return new VerificationResult(false, signerSubject, chainResult.message());
            }
        }

        return new VerificationResult(true, String.join("; ", signerNames), "Signature verified");
    }

    private static boolean verifyEncapsulatedSha1Digest(CMSSignedData cmsSignedData, byte[] signedContent) {
        if (cmsSignedData.getSignedContent() == null) {
            return false;
        }
        Object content = cmsSignedData.getSignedContent().getContent();
        if (!(content instanceof byte[] embeddedDigest)) {
            return false;
        }
        try {
            byte[] computedDigest = MessageDigest.getInstance("SHA-1").digest(signedContent);
            return Arrays.equals(embeddedDigest, computedDigest);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static boolean isValidByteRange(int[] byteRange, int contentLength) {
        if (byteRange == null || byteRange.length != 4) {
            return false;
        }
        int offset1 = byteRange[0];
        int length1 = byteRange[1];
        int offset2 = byteRange[2];
        int length2 = byteRange[3];
        if (offset1 != 0 || length1 < 0 || offset2 < 0 || length2 < 0) {
            return false;
        }
        long end1 = (long) offset1 + length1;
        long end2 = (long) offset2 + length2;
        return end1 <= offset2 && end2 <= contentLength;
    }

    private static List<X509Certificate> extractCertificates(Store<X509CertificateHolder> certStore) {
        List<X509Certificate> certs = new ArrayList<>();
        if (certStore == null) {
            return certs;
        }
        JcaX509CertificateConverter converter = new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME);
        for (X509CertificateHolder holder : certStore.getMatches(null)) {
            try {
                certs.add(converter.getCertificate(holder));
            } catch (CertificateException ignored) {
                // Skip unparseable auxiliary certificates
            }
        }
        return certs;
    }

    @SuppressWarnings("unchecked")
    private static X509Certificate findSignerCertificate(
            SignerInformation signerInfo,
            Store<X509CertificateHolder> embeddedCertStore,
            TrustSource trustSource
    ) {
        JcaX509CertificateConverter converter = new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME);

        if (embeddedCertStore != null) {
            Collection<X509CertificateHolder> matches = embeddedCertStore.getMatches(signerInfo.getSID());
            for (X509CertificateHolder holder : matches) {
                try {
                    return converter.getCertificate(holder);
                } catch (CertificateException ignored) {
                    // Try next match
                }
            }
        }

        for (X509Certificate trusted : trustSource.certificates()) {
            try {
                X509CertificateHolder holder = new X509CertificateHolder(trusted.getEncoded());
                if (signerInfo.getSID().match(holder)) {
                    return trusted;
                }
            } catch (CertificateException | IOException ignored) {
                // Continue checking
            }
        }
        return null;
    }

    private static Date resolveVerificationDate(SignerInformation signerInfo, PDSignature signature) {
        // 1. Prefer RFC 3161 timestamp token if present in unsigned attributes
        AttributeTable unsignedAttrs = signerInfo.getUnsignedAttributes();
        if (unsignedAttrs != null) {
            Attribute tsAttr = unsignedAttrs.get(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken);
            if (tsAttr != null && tsAttr.getAttrValues().size() > 0) {
                try {
                    ASN1Encodable encodable = tsAttr.getAttrValues().getObjectAt(0);
                    CMSSignedData tsCms = new CMSSignedData(encodable.toASN1Primitive().getEncoded());
                    TimeStampToken tst = new TimeStampToken(tsCms);
                    Date genTime = tst.getTimeStampInfo().getGenTime();
                    if (genTime != null) {
                        return genTime;
                    }
                } catch (IOException | CMSException | TSPException ignored) {
                    // Fall back to other signing time sources
                }
            }
        }

        // 2. CMS signed attribute signingTime
        AttributeTable signedAttrs = signerInfo.getSignedAttributes();
        if (signedAttrs != null) {
            Attribute signingTimeAttr = signedAttrs.get(PKCSObjectIdentifiers.pkcs_9_at_signingTime);
            if (signingTimeAttr != null && signingTimeAttr.getAttrValues().size() > 0) {
                try {
                    ASN1Primitive primitive = signingTimeAttr.getAttrValues().getObjectAt(0).toASN1Primitive();
                    Date signingTime = Time.getInstance(primitive).getDate();
                    if (signingTime != null) {
                        return signingTime;
                    }
                } catch (IllegalArgumentException ignored) {
                    // Fall back to PDF /M date
                }
            }
        }

        // 3. PDF signature dictionary /M date
        Calendar signDate = signature.getSignDate();
        if (signDate != null) {
            return signDate.getTime();
        }

        // 4. Current time
        return new Date();
    }

    private static ChainCheckResult verifyTrustChain(
            X509Certificate signerCert,
            List<X509Certificate> embeddedCerts,
            TrustSource trustSource,
            Date verificationDate
    ) {
        ChainCheckResult validityCheck = checkCertValidity(signerCert, verificationDate);
        if (!validityCheck.trusted()) {
            return validityCheck;
        }

        // Direct leaf certificate pinning
        if (matchesAnyCertificate(signerCert, trustSource.certificates())) {
            return ChainCheckResult.ok();
        }

        // Direct bare public key pinning
        if (trustSource.publicKey() != null && trustSource.publicKey().equals(signerCert.getPublicKey())) {
            return ChainCheckResult.ok();
        }

        // Walk certificate chain upward toward a trusted anchor
        return verifyChainRecursive(
                signerCert,
                embeddedCerts,
                trustSource,
                verificationDate,
                0,
                new HashSet<>(Set.of(certFingerprint(signerCert)))
        );
    }

    private static ChainCheckResult verifyChainRecursive(
            X509Certificate current,
            List<X509Certificate> embeddedCerts,
            TrustSource trustSource,
            Date verificationDate,
            int intermediatesBelow,
            Set<String> visited
    ) {
        if (intermediatesBelow > MAX_CERT_CHAIN_DEPTH) {
            return ChainCheckResult.fail("Certificate chain exceeds maximum depth (" + MAX_CERT_CHAIN_DEPTH + ")");
        }

        // 1. Check if any trusted certificate directly signed `current`
        for (X509Certificate anchor : trustSource.certificates()) {
            if (!current.getIssuerX500Principal().equals(anchor.getSubjectX500Principal())) {
                continue;
            }
            if (!verifyCertSignature(current, anchor.getPublicKey())) {
                continue;
            }
            ChainCheckResult anchorValidity = checkCertValidity(anchor, verificationDate);
            if (!anchorValidity.trusted()) {
                return anchorValidity;
            }
            ChainCheckResult caCheck = checkCaConstraints(anchor, intermediatesBelow);
            if (!caCheck.trusted()) {
                return caCheck;
            }
            return ChainCheckResult.ok();
        }

        // 2. Check if a bare trusted public key directly signed `current`
        if (trustSource.publicKey() != null && verifyCertSignature(current, trustSource.publicKey())) {
            return ChainCheckResult.ok();
        }

        // 3. Otherwise, try intermediate certificates embedded in the CMS structure
        ChainCheckResult lastFailure = null;
        for (X509Certificate candidate : embeddedCerts) {
            if (!current.getIssuerX500Principal().equals(candidate.getSubjectX500Principal())) {
                continue;
            }
            String fp = certFingerprint(candidate);
            if (visited.contains(fp)) {
                continue;
            }
            if (!verifyCertSignature(current, candidate.getPublicKey())) {
                continue;
            }
            ChainCheckResult candidateValidity = checkCertValidity(candidate, verificationDate);
            if (!candidateValidity.trusted()) {
                lastFailure = candidateValidity;
                continue;
            }
            ChainCheckResult caCheck = checkCaConstraints(candidate, intermediatesBelow);
            if (!caCheck.trusted()) {
                lastFailure = caCheck;
                continue;
            }

            if (matchesAnyCertificate(candidate, trustSource.certificates())) {
                return ChainCheckResult.ok();
            }

            Set<String> nextVisited = new HashSet<>(visited);
            nextVisited.add(fp);
            ChainCheckResult parentResult = verifyChainRecursive(
                    candidate,
                    embeddedCerts,
                    trustSource,
                    verificationDate,
                    intermediatesBelow + 1,
                    nextVisited
            );
            if (parentResult.trusted()) {
                return parentResult;
            }
            lastFailure = parentResult;
        }

        if (lastFailure != null) {
            return lastFailure;
        }
        return ChainCheckResult.fail(
                "Signer certificate is not trusted by the configured public key or certificate authority"
        );
    }

    private static ChainCheckResult checkCertValidity(X509Certificate cert, Date date) {
        try {
            cert.checkValidity(date);
            return ChainCheckResult.ok();
        } catch (CertificateExpiredException e) {
            return ChainCheckResult.fail(
                    "Certificate '" + cert.getSubjectX500Principal().getName() + "' was expired at signing time"
            );
        } catch (CertificateNotYetValidException e) {
            return ChainCheckResult.fail(
                    "Certificate '" + cert.getSubjectX500Principal().getName() + "' was not yet valid at signing time"
            );
        }
    }

    private static ChainCheckResult checkCaConstraints(X509Certificate caCert, int intermediatesBelow) {
        // v3 certificates must carry BasicConstraints with CA=true
        if (caCert.getVersion() >= 3) {
            int pathLen = caCert.getBasicConstraints();
            if (pathLen < 0) {
                return ChainCheckResult.fail(
                        "Issuer certificate '" + caCert.getSubjectX500Principal().getName() + "' is not a valid CA"
                );
            }
            if (intermediatesBelow > pathLen) {
                return ChainCheckResult.fail(
                        "Certificate chain violates pathLenConstraint of CA '"
                                + caCert.getSubjectX500Principal().getName() + "'"
                );
            }
        }

        boolean[] keyUsage = caCert.getKeyUsage();
        if (keyUsage != null && (keyUsage.length <= KEY_USAGE_KEY_CERT_SIGN || !keyUsage[KEY_USAGE_KEY_CERT_SIGN])) {
            return ChainCheckResult.fail(
                    "Issuer certificate '" + caCert.getSubjectX500Principal().getName()
                            + "' lacks keyCertSign key usage"
            );
        }

        return ChainCheckResult.ok();
    }

    private static boolean verifyCertSignature(X509Certificate cert, PublicKey issuerKey) {
        try {
            cert.verify(issuerKey, BouncyCastleProvider.PROVIDER_NAME);
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static boolean matchesAnyCertificate(X509Certificate target, List<X509Certificate> candidates) {
        try {
            byte[] targetEncoded = target.getEncoded();
            for (X509Certificate candidate : candidates) {
                if (Arrays.equals(targetEncoded, candidate.getEncoded())) {
                    return true;
                }
            }
        } catch (CertificateException ignored) {
            return false;
        }
        return false;
    }

    private static String certFingerprint(X509Certificate cert) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (GeneralSecurityException e) {
            return cert.getSubjectX500Principal().getName() + ":" + cert.getSerialNumber();
        }
    }

    private static TrustSource loadTrustSource(String publicKeyPath) throws IOException {
        Path path = resolveKeyPath(publicKeyPath);
        if (!Files.exists(path) || !Files.isRegularFile(path)) {
            throw new IOException("Trusted public key/certificate file not found: " + publicKeyPath);
        }

        byte[] raw = Files.readAllBytes(path);
        if (raw.length == 0) {
            throw new IOException("Trusted public key/certificate file is empty: " + publicKeyPath);
        }

        // 1. Try parsing as one or more X.509 certificates (PEM bundle or DER)
        List<X509Certificate> certs = tryParseCertificates(raw);
        if (!certs.isEmpty()) {
            return new TrustSource(certs, null);
        }

        // 2. Try parsing as a bare PEM or DER public key (SubjectPublicKeyInfo)
        PublicKey publicKey = tryParsePublicKey(raw);
        if (publicKey != null) {
            return new TrustSource(List.of(), publicKey);
        }

        throw new IOException("Unable to parse X.509 certificate or public key from: " + publicKeyPath);
    }

    private static List<X509Certificate> tryParseCertificates(byte[] raw) {
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509", BouncyCastleProvider.PROVIDER_NAME);
            Collection<? extends Certificate> parsed = factory.generateCertificates(new ByteArrayInputStream(raw));
            List<X509Certificate> result = new ArrayList<>();
            for (Certificate cert : parsed) {
                if (cert instanceof X509Certificate x509) {
                    result.add(x509);
                }
            }
            return result;
        } catch (GeneralSecurityException e) {
            return List.of();
        }
    }

    private static PublicKey tryParsePublicKey(byte[] raw) {
        // Attempt PEM SubjectPublicKeyInfo
        String text = new String(raw, StandardCharsets.UTF_8);
        if (text.contains("-----BEGIN")) {
            try (PEMParser parser = new PEMParser(new StringReader(text))) {
                Object obj = parser.readObject();
                if (obj instanceof SubjectPublicKeyInfo spki) {
                    return new JcaPEMKeyConverter()
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                            .getPublicKey(spki);
                }
            } catch (IOException ignored) {
                // Fall through to DER parsing
            }
        }

        // Attempt DER X.509 SubjectPublicKeyInfo
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(raw);
        for (String alg : List.of("RSA", "EC", "DSA", "Ed25519", "Ed448")) {
            try {
                return KeyFactory.getInstance(alg, BouncyCastleProvider.PROVIDER_NAME).generatePublic(keySpec);
            } catch (GeneralSecurityException ignored) {
                // Try next algorithm
            }
        }
        return null;
    }

    private static Path resolveKeyPath(String publicKeyPath) throws IOException {
        String trimmed = publicKeyPath.trim();
        if (trimmed.startsWith(FILE_URI_PREFIX)) {
            try {
                URI uri = URI.create(trimmed);
                if (uri.getAuthority() == null || uri.getAuthority().isEmpty()
                        || "localhost".equalsIgnoreCase(uri.getAuthority())) {
                    return Path.of(uri);
                }
            } catch (IllegalArgumentException ignored) {
                // Fall back to manual file:// stripping for relative paths or unencoded spaces
            }
            String remainder = trimmed.substring(FILE_URI_PREFIX.length());
            if (remainder.isBlank()) {
                throw new IOException("Public key file URI is empty: " + publicKeyPath);
            }
            String decoded = URLDecoder.decode(remainder, StandardCharsets.UTF_8);
            return Path.of(decoded);
        }
        return Path.of(trimmed);
    }

    private static void ensureBouncyCastleProvider() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private record TrustSource(List<X509Certificate> certificates, PublicKey publicKey) {
    }

    private record ChainCheckResult(boolean trusted, String message) {
        static ChainCheckResult ok() {
            return new ChainCheckResult(true, "");
        }

        static ChainCheckResult fail(String message) {
            return new ChainCheckResult(false, message);
        }
    }
}
