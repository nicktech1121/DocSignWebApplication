
package com.docsign;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;

/**
 * The ONLY public entry point of the cryptographic core, used by the Spring Boot application.
 * Everything works on byte arrays: documents uploaded by users are never written to disk.
 */
public final class DocSignCore {

    private DocSignCore() {}

    public enum Verdict { AUTHENTIC, MODIFIED_AFTER_SIGNING, NOT_TRUSTED, INVALID }

    /** Public part of the organisation's identity (no private key). */
    public record OrgIdentity(X509Certificate leaf, List<X509Certificate> chain, String pem,
                              String sha256Fingerprint, String commonName) {}

    public record VerificationResult(Verdict verdict, String message, String signerName, String issuer,
                                     String fingerprint, Instant claimedTime) {}

    // ------------------------------------------------------------------ identity

    /** Opens the keystore once, checks that the key is usable for signing, and exposes the public certificate. */
    public static OrgIdentity loadIdentity(Path keystore, char[] password, String alias)
            throws IOException, GeneralSecurityException {
        char[] pwCopy = password != null ? password.clone() : new char[0];
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(keystore)) {
                ks.load(in, pwCopy);
            }
            String chosen = alias;
            if (chosen == null || chosen.isBlank()) {
                chosen = null;
                for (String a : Collections.list(ks.aliases())) {
                    if (ks.isKeyEntry(a)) {
                        if (chosen != null) throw new GeneralSecurityException("Several keys in keystore: set the alias");
                        chosen = a;
                    }
                }
            }
            if (chosen == null || !ks.isKeyEntry(chosen)) throw new GeneralSecurityException("No private key found");
            if (ks.getKey(chosen, pwCopy) == null) throw new GeneralSecurityException("Private key unreadable");

            Certificate[] rawChain = ks.getCertificateChain(chosen);
            if (rawChain == null || rawChain.length == 0) {
                throw new GeneralSecurityException("No certificate chain found for alias");
            }
            Date now = new Date();
            List<X509Certificate> chain = new ArrayList<>(rawChain.length);
            for (Certificate c : rawChain) {
                if (!(c instanceof X509Certificate x)) {
                    throw new GeneralSecurityException("Non X.509 certificate in chain");
                }
                x.checkValidity(now);
                chain.add(x);
            }
            X509Certificate leaf = chain.get(0);
            Verifier.requireDigitalSignatureUsage(leaf);
            KeyPolicy.algorithmFor(leaf.getPublicKey()); // refuses weak keys

            byte[] der = leaf.getEncoded();
            String pem = "-----BEGIN CERTIFICATE-----\n"
                    + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
                    + "\n-----END CERTIFICATE-----\n";
            String fp = HexFormat.ofDelimiter(":").withUpperCase()
                    .formatHex(MessageDigest.getInstance("SHA-256").digest(der));
            return new OrgIdentity(leaf, List.copyOf(chain), pem, fp, CertNames.commonName(leaf));
        } finally {
            Arrays.fill(pwCopy, '\0');
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
    }

    public static List<X509Certificate> parseCertificates(byte[] pem) throws GeneralSecurityException {
        List<X509Certificate> out = new ArrayList<>();
        for (var c : CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(pem))) {
            out.add((X509Certificate) c);
        }
        return out;
    }

    // ------------------------------------------------------------------- signing

    /** Signs a PDF (integrated signature, incremental update). */
    public static byte[] signPdf(Path keystore, char[] password, String alias, byte[] pdf)
            throws IOException, GeneralSecurityException {
        return signPdf(keystore, password, alias, pdf, Instant.now());
    }

    /** Signs a PDF at a specific timestamp (integrated signature, incremental update). */
    public static byte[] signPdf(Path keystore, char[] password, String alias, byte[] pdf, Instant signingTime)
            throws IOException, GeneralSecurityException {
        if (!PdfVerification.looksLikePdf(pdf)) throw new IOException("Not a PDF file");
        return PdfSigning.sign(keystore, alias, password, pdf, signingTime);
    }

    /** Signs any file; returns the content of the detached signature file (.sig). */
    public static byte[] signDetached(Path keystore, char[] password, String alias, byte[] data)
            throws IOException, GeneralSecurityException {
        char[] pwCopy = password != null ? password.clone() : new char[0];
        try {
            SignatureFile sf = Signer.signDigest(keystore, alias, pwCopy, FileDigest.of(data), null);
            return sf.serialize().getBytes(StandardCharsets.UTF_8);
        } catch (Verifier.VerificationException e) {
            throw new GeneralSecurityException(e.getMessage());
        } finally {
            Arrays.fill(pwCopy, '\0');
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
    }

    // -------------------------------------------------------------- verification

    /**
     * @param anchors certificates that count as "the organisation"
     * @param at      date at which the certificate must have been valid (use the registry's signing time when known)
     */
    public static VerificationResult verifyPdf(byte[] pdf, List<X509Certificate> anchors, Instant at) {
        PdfVerification.Report r = PdfVerification.verify(pdf, anchors, at);
        return new VerificationResult(Verdict.valueOf(r.verdict().name()), r.message(), r.signerName(), r.issuer(),
                r.sha256Fingerprint(), r.claimedTime());
    }

    public static VerificationResult verifyDetached(byte[] document, byte[] signatureFile,
                                                    List<X509Certificate> anchors, Instant at) {
        try {
            SignatureFile sf = SignatureFile.parse(new String(signatureFile, StandardCharsets.UTF_8));
            Verifier.Report r = Verifier.verify(FileDigest.of(document), sf, anchors, false, List.of(), false, at);
            return new VerificationResult(Verdict.AUTHENTIC,
                    "Signature valide : le document est intact et vient de l'organisation.",
                    null, Text.safe(r.issuer()), r.sha256Fingerprint(), r.signedAt());
        } catch (Verifier.VerificationException e) {
            String m = String.valueOf(e.getMessage());
            if (m.contains("does NOT match")) {
                return new VerificationResult(Verdict.INVALID,
                        "Le document ne correspond pas à cette signature (document modifié ou mauvais fichier).",
                        null, null, null, null);
            }
            if (m.contains("NOT trusted") || m.contains("expired") || m.contains("No trust anchor")) {
                return new VerificationResult(Verdict.NOT_TRUSTED,
                        "La signature est techniquement correcte, mais le certificat n'est pas celui de l'organisation "
                                + "(ou n'était pas valide à la date de signature).", null, null, null, null);
            }
            return new VerificationResult(Verdict.INVALID, "Signature invalide.", null, null, null, null);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            return new VerificationResult(Verdict.INVALID, "Fichier de signature invalide ou illisible.",
                    null, null, null, null);
        }
    }

    // ------------------------------------------------------------------- helpers

    public static boolean looksLikePdf(byte[] data) {
        return PdfVerification.looksLikePdf(data);
    }

    public static String sha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String sha256Hex(String text) {
        return sha256Hex((text == null ? "" : text).getBytes(StandardCharsets.UTF_8));
    }

    /** QR code as an SVG image in a data: URI (used to enrol an authenticator app; no image library needed). */
    public static String qrSvgDataUri(String text) {
        QrCode qr = QrCode.encode(text.getBytes(StandardCharsets.UTF_8));
        int quiet = 4, n = qr.size + 2 * quiet;
        StringBuilder path = new StringBuilder();
        for (int y = 0; y < qr.size; y++) {
            for (int x = 0; x < qr.size; x++) {
                if (qr.get(x, y)) path.append('M').append(x + quiet).append(' ').append(y + quiet).append("h1v1h-1z");
            }
        }
        String svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 " + n + ' ' + n
                + "\" shape-rendering=\"crispEdges\"><rect width=\"" + n + "\" height=\"" + n
                + "\" fill=\"#fff\"/><path d=\"" + path + "\" fill=\"#000\"/></svg>";
        return "data:image/svg+xml;base64," + Base64.getEncoder().encodeToString(svg.getBytes(StandardCharsets.UTF_8));
    }
}