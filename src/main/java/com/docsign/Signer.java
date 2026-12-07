package com.docsign;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

final class Signer {

    private Signer() {}

    /** Optional RFC 3161 timestamping: TSA endpoint and the trust anchors used to verify its answer. */
    record TimestampOptions(java.net.URI tsaUri, List<X509Certificate> tsaAnchors) {}

    /**
     * Signs {@code input} and writes a detached signature to {@code output}.
     * The output file is created with CREATE_NEW: an existing file is never overwritten.
     */
    static SignatureFile sign(Path keystore, String alias, char[] password, Path input, Path output,
                     TimestampOptions timestamp)
            throws IOException, GeneralSecurityException, Verifier.VerificationException {
        SignatureFile sf = signDigest(keystore, alias, password, FileDigest.of(input), timestamp);
        Files.writeString(output, sf.serialize(),
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        return sf;
    }

    /** Signs an already computed document digest; nothing is read from or written to disk except the keystore. */
    static SignatureFile signDigest(Path keystore, String alias, char[] password, FileDigest fd,
                                    TimestampOptions timestamp)
            throws IOException, GeneralSecurityException, Verifier.VerificationException {

        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystore)) {
            ks.load(in, password);
        }
        String chosen = chooseAlias(ks, alias);

        Key key = ks.getKey(chosen, password);
        if (!(key instanceof PrivateKey privateKey)) {
            throw new GeneralSecurityException("Alias does not hold a private key");
        }
        Certificate[] chain = ks.getCertificateChain(chosen);
        if (chain == null || chain.length == 0) {
            throw new GeneralSecurityException("No certificate chain for this alias");
        }
        List<X509Certificate> certs = new ArrayList<>();
        for (Certificate c : chain) {
            if (!(c instanceof X509Certificate x)) {
                throw new GeneralSecurityException("Non X.509 certificate in chain");
            }
            certs.add(x);
        }
        X509Certificate leaf = certs.get(0);

        leaf.checkValidity(); // refuse to sign with an expired / not-yet-valid certificate
        Verifier.requireDigitalSignatureUsage(leaf);
        String algorithm = KeyPolicy.algorithmFor(leaf.getPublicKey());

        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        byte[] leafFingerprint = MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded());
        byte[] payload = SignatureFile.signedPayload(fd.digest(), fd.size(), now, algorithm, leafFingerprint);

        Signature s = KeyPolicy.newSignature(algorithm);
        s.initSign(privateKey);
        s.update(payload);
        byte[] sigBytes = s.sign();

        // Trusted time: the TSA signs a hash of our signature value. Fail closed if it cannot be obtained/verified.
        byte[] token = null;
        if (timestamp != null) {
            token = TimestampClient.stamp(timestamp.tsaUri(), sigBytes, timestamp.tsaAnchors());
        }

        List<byte[]> der = new ArrayList<>();
        for (X509Certificate c : certs) der.add(c.getEncoded());
        SignatureFile sf = new SignatureFile(fd.digest(), fd.size(), now, algorithm,
                Collections.unmodifiableList(der), sigBytes, token);

        // Self-check before publishing the signature (detects faults / mismatched key and certificate).
        Signature check = KeyPolicy.newSignature(algorithm);
        check.initVerify(leaf.getPublicKey());
        check.update(payload);
        if (!check.verify(sigBytes)) {
            throw new GeneralSecurityException("Self-verification failed: key does not match certificate");
        }
        return sf;
    }

    private static String chooseAlias(KeyStore ks, String requested) throws GeneralSecurityException {
        if (requested != null) {
            if (!ks.isKeyEntry(requested)) throw new GeneralSecurityException("Unknown key alias");
            return requested;
        }
        String found = null;
        for (String a : Collections.list(ks.aliases())) {
            if (ks.isKeyEntry(a)) {
                if (found != null) {
                    throw new GeneralSecurityException("Several keys in keystore: specify --alias");
                }
                found = a;
            }
        }
        if (found == null) throw new GeneralSecurityException("No private key in keystore");
        return found;
    }
}
