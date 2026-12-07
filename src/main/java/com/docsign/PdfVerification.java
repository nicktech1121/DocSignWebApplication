
package com.docsign;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Store;

/**
 * Strict verification of PDF signatures for a service open to the public.
 *
 * Unlike a naive check (which only verifies the signed byte range), this verifier requires that the signature
 * covers THE WHOLE FILE: anything appended after the signature (incremental update, hidden content, junk) makes
 * the verdict MODIFIED_AFTER_SIGNING. It also checks that the signature container sits exactly in the gap between
 * the two signed ranges, accepts only strong digest and signature algorithms, and validates the signer certificate
 * against the given trust anchors at a given date.
 */
final class PdfVerification {

    enum Verdict { AUTHENTIC, MODIFIED_AFTER_SIGNING, NOT_TRUSTED, INVALID }

    record Report(Verdict verdict, String message, String signerName, String issuer, String sha256Fingerprint,
                  Instant claimedTime, int signatureCount) {}

    private static final Set<String> SUBFILTERS = Set.of("adbe.pkcs7.detached", "ETSI.CAdES.detached");
    private static final Set<String> DIGESTS = Set.of(
            "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3"); // SHA-256/384/512
    private static final Set<String> SIGNATURE_ALGS = Set.of(
            "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4",             // ecdsa-with-SHA2
            "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10",                                  // rsaEncryption, PSS
            "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13");       // sha2WithRSA

    private PdfVerification() {}

    static Report verify(byte[] pdf, List<X509Certificate> anchors, Instant at) {
        return verify(pdf, anchors, at, false);
    }

    static Report verify(byte[] pdf, List<X509Certificate> anchors, Instant at, boolean checkRevocation) {
        if (java.security.Security.getProvider("BC") == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }
        if (!looksLikePdf(pdf)) {
            return invalid("Ce fichier n'est pas un PDF.", 0);
        }
        try (PDDocument doc = Loader.loadPDF(pdf)) {
            List<PDSignature> sigs = doc.getSignatureDictionaries();
            if (sigs == null || sigs.isEmpty()) {
                return invalid("Aucune signature numérique trouvée dans ce PDF.", 0);
            }
            Report best = null;
            for (PDSignature s : sigs) {
                Report r = check(pdf, s, anchors, at, checkRevocation, sigs.size());
                if (best == null || rank(r.verdict()) < rank(best.verdict())) best = r;
            }
            return best;
        } catch (IOException | RuntimeException e) {
            return invalid("Ce PDF est illisible ou endommagé.", 0);
        }
    }

    static boolean looksLikePdf(byte[] data) {
        if (data == null || data.length < 5) return false;
        int limit = Math.min(data.length - 5, 1024);
        for (int i = 0; i <= limit; i++) {
            if (data[i] == '%' && data[i + 1] == 'P' && data[i + 2] == 'D' && data[i + 3] == 'F' && data[i + 4] == '-') {
                return true;
            }
        }
        return false;
    }

    /** Lower is better. AUTHENTIC wins over everything; a clearly forged file never gets a better verdict. */
    private static int rank(Verdict v) {
        return switch (v) {
            case AUTHENTIC -> 0;
            case MODIFIED_AFTER_SIGNING -> 1;
            case NOT_TRUSTED -> 2;
            case INVALID -> 3;
        };
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Report check(byte[] pdf, PDSignature sig, List<X509Certificate> anchors, Instant at,
                                boolean checkRevocation, int count) {
        try {
            String sub = sig.getSubFilter();
            if (sub == null || !SUBFILTERS.contains(sub)) {
                return invalid("Format de signature non pris en charge.", count);
            }
            int[] br = sig.getByteRange();
            if (br == null || br.length != 4) return invalid("Zone signée invalide.", count);
            long a = br[0], b = br[1], c = br[2], d = br[3];
            if (a != 0 || b <= 0 || c < b || d < 0 || c + d > pdf.length) {
                return invalid("Zone signée incohérente.", count);
            }

            // The signature container must be exactly the hexadecimal string located in the gap
            if (c - b < 4 || pdf[(int) b] != '<' || pdf[(int) c - 1] != '>') {
                return invalid("Conteneur de signature mal placé.", count);
            }
            byte[] cms = hexDecode(pdf, (int) b + 1, (int) c - 1);
            if (cms == null || cms.length == 0) return invalid("Conteneur de signature illisible.", count);

            byte[] signedContent = new byte[(int) (b + d)];
            System.arraycopy(pdf, 0, signedContent, 0, (int) b);
            System.arraycopy(pdf, (int) c, signedContent, (int) b, (int) d);

            CMSSignedData signed = new CMSSignedData(new CMSProcessableByteArray(signedContent), cms);
            Collection<SignerInformation> signers = signed.getSignerInfos().getSigners();
            if (signers.size() != 1) return invalid("Une seule signature par conteneur est acceptée.", count);
            SignerInformation si = signers.iterator().next();
            if (!DIGESTS.contains(si.getDigestAlgOID()) || !SIGNATURE_ALGS.contains(si.getEncryptionAlgOID())) {
                return invalid("Algorithme de signature trop faible ou non pris en charge.", count);
            }

            Store<X509CertificateHolder> store = signed.getCertificates();
            Collection<X509CertificateHolder> matches = store.getMatches(si.getSID());
            if (matches.isEmpty()) return invalid("Certificat du signataire introuvable.", count);
            JcaX509CertificateConverter conv = new JcaX509CertificateConverter().setProvider("BC");
            X509Certificate leaf = conv.getCertificate(matches.iterator().next());

            if (!acceptableKey(leaf)) return invalid("Clé du signataire trop faible ou non conforme.", count);
            boolean sigOk;
            try {
                sigOk = si.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(leaf));
            } catch (Exception e) {
                sigOk = false;
            }
            if (!sigOk) return invalid("La signature cryptographique est invalide : le document a été modifié.", count);

            String fp = HexFormat.ofDelimiter(":").withUpperCase()
                    .formatHex(MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded()));
            Instant claimed = sig.getSignDate() == null ? null : sig.getSignDate().toInstant();
            String name = CertNames.commonName(leaf);
            String issuer = Text.safe(leaf.getIssuerX500Principal().getName());

            // Trust: the signer certificate must chain to (or be) one of the anchors, valid at the given date
            List<X509Certificate> pool = new ArrayList<>();
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            for (X509CertificateHolder h : store.getMatches(null)) {
                pool.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(h.getEncoded())));
            }
            try {
                Verifier.requireDigitalSignatureUsage(leaf);
                TrustValidator.validate(TimestampVerifier.orderChain(leaf, pool), anchors, at, checkRevocation);
            } catch (Verifier.VerificationException | GeneralSecurityException e) {
                return new Report(Verdict.NOT_TRUSTED,
                        "La signature est techniquement correcte, mais le certificat du signataire n'est pas celui de "
                                + "l'organisation (ou n'était pas valide à la date de signature).",
                        name, issuer, fp, claimed, count);
            }

            if (c + d != pdf.length) {
                return new Report(Verdict.MODIFIED_AFTER_SIGNING,
                        "Le document a été modifié APRÈS la signature de l'organisation : "
                                + "le contenu actuel n'est pas celui qui a été signé.",
                        name, issuer, fp, claimed, count);
            }
            return new Report(Verdict.AUTHENTIC, "Signature valide : le document est intact et vient de l'organisation.",
                    name, issuer, fp, claimed, count);
        } catch (Exception e) {
            return invalid("Signature invalide ou illisible.", count);
        }
    }

    private static boolean acceptableKey(X509Certificate cert) {
        try {
            KeyPolicy.algorithmFor(cert.getPublicKey());
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static byte[] hexDecode(byte[] src, int from, int to) {
        int n = to - from;
        if (n % 2 != 0) return null;
        byte[] out = new byte[n / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(src[from + 2 * i], 16), lo = Character.digit(src[from + 2 * i + 1], 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) (hi << 4 | lo);
        }
        return out;
    }

    private static Report invalid(String message, int count) {
        return new Report(Verdict.INVALID, message, null, null, null, null, count);
    }
}