
package com.docsign;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.TimeZone;

import javax.security.auth.DestroyFailedException;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureInterface;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/** Signs a PDF held in memory (incremental update: the original bytes are preserved untouched). */
final class PdfSigning {

    private static final int SIGNATURE_SPACE = 50_000; // room for a certificate chain
    private static final TimeZone UTC = TimeZone.getTimeZone("UTC");

    private PdfSigning() {}

    static byte[] sign(Path keystore, String alias, char[] password, byte[] pdf)
            throws IOException, GeneralSecurityException {
        return sign(keystore, alias, password, pdf, Instant.now());
    }

    static byte[] sign(Path keystore, String alias, char[] password, byte[] pdf, Instant signingTime)
            throws IOException, GeneralSecurityException {
        if (java.security.Security.getProvider("BC") == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }

        Instant effectiveTime = (signingTime != null ? signingTime : Instant.now()).truncatedTo(ChronoUnit.SECONDS);
        Date validationDate = Date.from(effectiveTime);
        char[] localPassword = password != null ? password.clone() : new char[0];
        PrivateKey privateKey = null;

        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(keystore)) {
                ks.load(in, localPassword);
            }
            String chosen = chooseAlias(ks, alias);
            Key key = ks.getKey(chosen, localPassword);
            if (!(key instanceof PrivateKey pk)) {
                throw new GeneralSecurityException("Alias does not hold a private key");
            }
            privateKey = pk;

            Certificate[] chain = ks.getCertificateChain(chosen);
            if (chain == null || chain.length == 0) {
                throw new GeneralSecurityException("No certificate chain for this alias");
            }
            List<X509Certificate> certs = validateChain(chain, validationDate);
            X509Certificate leaf = certs.get(0);
            Verifier.requireDigitalSignatureUsage(leaf);
            String algorithm = KeyPolicy.algorithmFor(leaf.getPublicKey()); // refuses weak keys

            final PrivateKey signingKey = privateKey;
            try (PDDocument doc = Loader.loadPDF(pdf)) {
                PDSignature signature = new PDSignature();
                signature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
                signature.setSubFilter(PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED);
                signature.setName(CertNames.commonName(leaf));
                signature.setReason("Document signé numériquement / Digitally signed document");
                Calendar cal = Calendar.getInstance(UTC);
                cal.setTimeInMillis(effectiveTime.toEpochMilli());
                signature.setSignDate(cal);

                SignatureOptions options = new SignatureOptions();
                options.setPreferredSignatureSize(SIGNATURE_SPACE);
                SignatureInterface signer = content -> cms(content, signingKey, certs, algorithm);
                doc.addSignature(signature, signer, options);

                ByteArrayOutputStream out = new ByteArrayOutputStream(pdf.length + SIGNATURE_SPACE * 2 + 4096);
                doc.saveIncremental(out);
                byte[] signed = out.toByteArray();
                options.close();

                // The original document must still be an exact prefix: nothing was rewritten
                if (signed.length <= pdf.length
                        || !Arrays.equals(pdf, 0, pdf.length, signed, 0, pdf.length)) {
                    throw new GeneralSecurityException("Internal error: the original PDF bytes were altered");
                }
                return signed;
            }
        } finally {
            Arrays.fill(localPassword, '\0');
            if (password != null) {
                Arrays.fill(password, '\0');
            }
            if (privateKey != null && !privateKey.isDestroyed()) {
                try {
                    privateKey.destroy();
                } catch (DestroyFailedException ignored) {
                    // Best-effort destruction depending on JCA provider support
                }
            }
        }
    }

    private static List<X509Certificate> validateChain(Certificate[] chain, Date at)
            throws GeneralSecurityException {
        List<X509Certificate> certs = new ArrayList<>(chain.length);
        for (Certificate c : chain) {
            if (!(c instanceof X509Certificate x)) {
                throw new GeneralSecurityException("Non X.509 certificate in chain");
            }
            x.checkValidity(at);
            certs.add(x);
        }
        for (int i = 0; i < certs.size() - 1; i++) {
            X509Certificate subject = certs.get(i);
            X509Certificate issuer = certs.get(i + 1);
            if (!subject.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
                throw new GeneralSecurityException("Broken certificate chain at index " + i);
            }
            subject.verify(issuer.getPublicKey());
        }
        return certs;
    }

    private static byte[] cms(InputStream content, PrivateKey key, List<X509Certificate> certs, String algorithm)
            throws IOException {
        try {
            byte[] data = content.readAllBytes();
            String bcAlgo = KeyPolicy.SIG_ECDSA.equals(algorithm) ? "SHA384withECDSA" : "SHA384withRSA";
            ContentSigner contentSigner = new JcaContentSignerBuilder(bcAlgo).setProvider("BC").build(key);
            CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
            gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                    new JcaDigestCalculatorProviderBuilder().setProvider("BC").build())
                    .build(contentSigner, certs.get(0)));
            gen.addCertificates(new JcaCertStore(certs));
            CMSSignedData signedData = gen.generate(new CMSProcessableByteArray(data), false);
            return signedData.getEncoded();
        } catch (Exception e) {
            throw new IOException("CMS signature failed", e);
        }
    }

    private static String chooseAlias(KeyStore ks, String requested) throws GeneralSecurityException {
        if (requested != null && !requested.isBlank()) {
            if (!ks.isKeyEntry(requested)) throw new GeneralSecurityException("Unknown key alias");
            return requested;
        }
        String found = null;
        for (String a : Collections.list(ks.aliases())) {
            if (ks.isKeyEntry(a)) {
                if (found != null) throw new GeneralSecurityException("Several keys in keystore: specify the alias");
                found = a;
            }
        }
        if (found == null) throw new GeneralSecurityException("No private key in keystore");
        return found;
    }
}