
package com.docsign;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;

/**
 * Cryptographic policy: the ONLY place where algorithms and minimum key strengths are defined.
 * The algorithm is derived from the signer's public key, never trusted from untrusted metadata.
 */
final class KeyPolicy {

    static final String FILE_HASH = "SHA-384";
    static final int FILE_HASH_LEN = 48;
    static final String SIG_ECDSA = "SHA384withECDSA";
    static final String SIG_RSA_PSS = "RSASSA-PSS";
    static final String SIG_RSA_CMS = "SHA384withRSA";

    static final int MIN_EC_BITS = 256;
    static final int MIN_RSA_BITS = 3072;

    private KeyPolicy() {}

    /** Returns the policy signature algorithm for this key, or throws if the key is too weak/unsupported. */
    static String algorithmFor(PublicKey key) throws GeneralSecurityException {
        if (key instanceof ECPublicKey ec) {
            int bits = ec.getParams().getOrder().bitLength();
            if (bits < MIN_EC_BITS) {
                throw new GeneralSecurityException("EC key too weak (" + bits + " bits; minimum P-256 required)");
            }
            return SIG_ECDSA;
        }
        if (key instanceof RSAPublicKey rsa) {
            int bits = rsa.getModulus().bitLength();
            if (bits < MIN_RSA_BITS) {
                throw new GeneralSecurityException("RSA key too weak (" + bits + " bits; minimum " + MIN_RSA_BITS + " bits required)");
            }
            return SIG_RSA_PSS;
        }
        throw new GeneralSecurityException("Unsupported key type (only EC and RSA are accepted)");
    }

    /** Returns the JCA signature algorithm name suitable for CMS/PKCS#7 PDF envelopes. */
    static String cmsSignatureAlgorithmFor(PublicKey key) throws GeneralSecurityException {
        String alg = algorithmFor(key);
        return SIG_ECDSA.equals(alg) ? SIG_ECDSA : SIG_RSA_CMS;
    }

    static Signature newSignature(String algorithm) throws GeneralSecurityException {
        Signature s = Signature.getInstance(algorithm);
        if (SIG_RSA_PSS.equals(algorithm)) {
            s.setParameter(new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1));
        }
        return s;
    }
}