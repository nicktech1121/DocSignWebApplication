
package com.docsign;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

final class Verifier {

    /** Outcome of a successful cryptographic verification. */
    record Report(boolean trusted, String subject, String issuer, String sha256Fingerprint, Instant signedAt,
                  boolean timestampPresent, Instant trustedTime, String tsaSubject) {}

    static final class VerificationException extends Exception {
        private static final long serialVersionUID = 1L;

        VerificationException(String msg) { super(msg); }
    }

    private Verifier() {}

    static Report verify(Path file, Path sigPath, List<X509Certificate> anchors, boolean allowUntrusted,
                         List<X509Certificate> tsaAnchors, boolean requireTimestamp)
            throws IOException, GeneralSecurityException, VerificationException {
        return verify(FileDigest.of(file), SignatureFile.read(sigPath), anchors, allowUntrusted,
                tsaAnchors, requireTimestamp, null, false);
    }

    static Report verify(FileDigest fd, SignatureFile sf, List<X509Certificate> anchors, boolean allowUntrusted,
                         List<X509Certificate> tsaAnchors, boolean requireTimestamp, Instant asOf)
            throws IOException, GeneralSecurityException, VerificationException {
        return verify(fd, sf, anchors, allowUntrusted, tsaAnchors, requireTimestamp, asOf, false);
    }

    /**
     * @param asOf            time at which the signer certificate must have been valid when no trusted timestamp exists;
     *                        null means "now". The web application passes the time recorded in its own registry.
     * @param checkRevocation whether PKIX revocation checking (CRL/OCSP) should be enabled during trust validation
     */
    static Report verify(FileDigest fd, SignatureFile sf, List<X509Certificate> anchors, boolean allowUntrusted,
                         List<X509Certificate> tsaAnchors, boolean requireTimestamp, Instant asOf,
                         boolean checkRevocation)
            throws IOException, GeneralSecurityException, VerificationException {

        // 1. Document integrity
        if (fd.size() != sf.fileSize() || !MessageDigest.isEqual(fd.digest(), sf.digest())) {
            throw new VerificationException("The document does NOT match the signature (modified or wrong file)");
        }

        // 2. Certificates (untrusted input until validated)
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> chain = new ArrayList<>();
        for (byte[] der : sf.certChainDer()) {
            try {
                chain.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der)));
            } catch (ClassCastException | java.security.cert.CertificateException e) {
                throw new VerificationException("Invalid certificate in signature");
            }
        }
        if (chain.isEmpty()) {
            throw new VerificationException("No certificate in signature");
        }
        X509Certificate leaf = chain.get(0);

        // 3. Algorithm comes from the key, not from the file
        String expected = KeyPolicy.algorithmFor(leaf.getPublicKey());
        if (!expected.equals(sf.sigAlgorithm())) {
            throw new VerificationException("Unexpected signature algorithm");
        }
        requireDigitalSignatureUsage(leaf);

        // 4. Signature
        byte[] fingerprint = MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded());
        byte[] payload = SignatureFile.signedPayload(sf.digest(), sf.fileSize(), sf.signedAt(), expected, fingerprint);
        Signature s = KeyPolicy.newSignature(expected);
        s.initVerify(leaf.getPublicKey());
        s.update(payload);
        boolean ok;
        try {
            ok = s.verify(sf.signature());
        } catch (java.security.SignatureException e) {
            ok = false;
        }
        if (!ok) throw new VerificationException("Cryptographic signature is INVALID");

        // 5. Trusted time (RFC 3161), if the signature carries a timestamp and TSA anchors were supplied
        Instant validationTime = asOf != null ? asOf : Instant.now();
        Instant trustedTime = null;
        String tsaSubject = null;
        if (sf.timestamp() != null && !tsaAnchors.isEmpty()) {
            TimestampVerifier.Result tr = TimestampVerifier.verify(
                    sf.timestamp(), TimestampClient.imprintOf(sf.signature()), null, tsaAnchors);
            trustedTime = tr.genTime();
            tsaSubject = tr.tsaSubject();
            validationTime = trustedTime; // the signer certificate must have been valid when the TSA vouched for it
        }
        if (requireTimestamp && trustedTime == null) {
            throw new VerificationException("No verified timestamp (needs a timestamp in the .sig and --tsa-trust)");
        }

        // 6. Trust in the signer
        boolean trusted = false;
        if (anchors.isEmpty()) {
            if (!allowUntrusted) {
                throw new VerificationException(
                        "No trust anchor given (--trust cert.pem). Use --allow-untrusted to check integrity only.");
            }
        } else {
            TrustValidator.validate(chain, anchors, validationTime, checkRevocation);
            trusted = true;
        }

        return new Report(trusted,
                leaf.getSubjectX500Principal().getName(),
                leaf.getIssuerX500Principal().getName(),
                HexFormat.ofDelimiter(":").withUpperCase().formatHex(fingerprint),
                sf.signedAt(), sf.timestamp() != null, trustedTime, tsaSubject);
    }

    static void requireDigitalSignatureUsage(X509Certificate cert) throws GeneralSecurityException {
        boolean[] ku = cert.getKeyUsage();
        if (ku == null || ku.length == 0 || !ku[0]) {
            throw new GeneralSecurityException("Certificate is not authorised for digital signatures (KeyUsage)");
        }
    }
}