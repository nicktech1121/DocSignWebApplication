// package com.docsign;

// import java.io.ByteArrayInputStream;
// import java.io.IOException;
// import java.math.BigInteger;
// import java.security.GeneralSecurityException;
// import java.security.MessageDigest;
// import java.security.PublicKey;
// import java.security.Signature;
// import java.security.cert.CertificateFactory;
// import java.security.cert.X509Certificate;
// import java.security.interfaces.ECPublicKey;
// import java.security.interfaces.RSAPublicKey;
// import java.text.ParseException;
// import java.time.Instant;
// import java.util.ArrayList;
// import java.util.HashMap;
// import java.util.List;
// import java.util.Map;

// import org.bouncycastle.asn1.ASN1Encoding;
// import org.bouncycastle.asn1.ASN1GeneralizedTime;
// import org.bouncycastle.asn1.ASN1Integer;
// import org.bouncycastle.asn1.ASN1ObjectIdentifier;
// import org.bouncycastle.asn1.ASN1OctetString;
// import org.bouncycastle.asn1.ASN1Primitive;
// import org.bouncycastle.asn1.ASN1Sequence;
// import org.bouncycastle.asn1.ASN1Set;
// import org.bouncycastle.asn1.ASN1TaggedObject;

// /**
//  * Strict verifier for RFC 3161 time-stamp tokens (CMS SignedData wrapping a TSTInfo).
//  * Uses only the Bouncy Castle ASN.1 parser; all cryptography and certificate handling is done by the JDK.
//  *
//  * A token is accepted only if: the imprint matches, the CMS signature is valid, the signed attributes bind the
//  * TSTInfo and the TSA certificate (ESS), the TSA certificate carries the critical id-kp-timeStamping EKU, and the
//  * TSA chain is trusted at the time the token states (genTime).
//  */
// final class TimestampVerifier {

//     record Result(Instant genTime, String tsaSubject) {}

//     static final String OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
//     static final String OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
//     static final String OID_ATTR_CONTENT_TYPE = "1.2.840.113549.1.9.3";
//     static final String OID_ATTR_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
//     static final String OID_ESS_CERT_V1 = "1.2.840.113549.1.9.16.2.12";
//     static final String OID_ESS_CERT_V2 = "1.2.840.113549.1.9.16.2.47";
//     static final String OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.8";
//     static final String OID_SHA1 = "1.3.14.3.2.26";
//     static final String OID_SHA256 = "2.16.840.1.101.3.4.2.1";
//     static final String OID_SHA384 = "2.16.840.1.101.3.4.2.2";
//     static final String OID_SHA512 = "2.16.840.1.101.3.4.2.3";

//     private static final int MIN_TSA_RSA_BITS = 2048;
//     private static final int MIN_TSA_EC_BITS = 256;

//     private TimestampVerifier() {}

//     /**
//      * @param expectedImprint SHA-256 hash that the token must cover
//      * @param expectedNonce   nonce of the request, or null when verifying a stored token
//      */
//     static Result verify(byte[] tokenDer, byte[] expectedImprint, BigInteger expectedNonce,
//                          List<X509Certificate> tsaAnchors)
//             throws Verifier.VerificationException, GeneralSecurityException {
//         try {
//             return doVerify(tokenDer, expectedImprint, expectedNonce, tsaAnchors);
//         } catch (IOException | ParseException | RuntimeException e) {
//             // Any parsing failure of untrusted ASN.1 (IllegalArgument, ClassCast, IndexOutOfBounds, ...)
//             throw new Verifier.VerificationException("Malformed timestamp token");
//         }
//     }

//     private static Result doVerify(byte[] tokenDer, byte[] expectedImprint, BigInteger expectedNonce,
//                                    List<X509Certificate> tsaAnchors)
//             throws IOException, ParseException, GeneralSecurityException, Verifier.VerificationException {

//         // ---- ContentInfo / SignedData
//         ASN1Sequence ci = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(tokenDer));
//         if (ci.size() != 2 || !OID_SIGNED_DATA.equals(oid(ci.getObjectAt(0)))) {
//             throw fail("Timestamp is not a CMS SignedData");
//         }
//         ASN1Sequence sd = ASN1Sequence.getInstance(explicit(ci.getObjectAt(1), 0));
//         if (sd.size() < 5) throw fail("Malformed SignedData");

//         ASN1Sequence encap = ASN1Sequence.getInstance(sd.getObjectAt(2));
//         if (!OID_TST_INFO.equals(oid(encap.getObjectAt(0))) || encap.size() != 2) {
//             throw fail("Timestamp does not contain a TSTInfo");
//         }
//         byte[] tstBytes = ASN1OctetString.getInstance(explicit(encap.getObjectAt(1), 0)).getOctets();

//         List<X509Certificate> pool = new ArrayList<>();
//         for (int i = 3; i < sd.size() - 1; i++) {
//             ASN1TaggedObject t = ASN1TaggedObject.getInstance(sd.getObjectAt(i));
//             if (t.hasContextTag(0)) {
//                 CertificateFactory cf = CertificateFactory.getInstance("X.509");
//                 for (var e : ASN1Set.getInstance(t, false)) {
//                     if (e.toASN1Primitive() instanceof ASN1Sequence cert) {
//                         pool.add((X509Certificate) cf.generateCertificate(
//                                 new ByteArrayInputStream(cert.getEncoded(ASN1Encoding.DER))));
//                     }
//                 }
//             }
//         }
//         ASN1Set signerInfos = ASN1Set.getInstance(sd.getObjectAt(sd.size() - 1));
//         if (signerInfos.size() != 1) throw fail("Exactly one signer is required");

//         // ---- TSTInfo: imprint, nonce, time
//         ASN1Sequence tst = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(tstBytes));
//         if (!BigInteger.ONE.equals(ASN1Integer.getInstance(tst.getObjectAt(0)).getValue())) {
//             throw fail("Unsupported TSTInfo version");
//         }
//         ASN1Sequence imprint = ASN1Sequence.getInstance(tst.getObjectAt(2));
//         String imprintAlg = oid(ASN1Sequence.getInstance(imprint.getObjectAt(0)).getObjectAt(0));
//         byte[] imprintHash = ASN1OctetString.getInstance(imprint.getObjectAt(1)).getOctets();
//         if (!OID_SHA256.equals(imprintAlg) || !MessageDigest.isEqual(imprintHash, expectedImprint)) {
//             throw fail("Timestamp does not cover this signature");
//         }
//         Instant genTime = ASN1GeneralizedTime.getInstance(tst.getObjectAt(4)).getDate().toInstant();
//         BigInteger nonce = null;
//         for (int i = 5; i < tst.size(); i++) {
//             if (tst.getObjectAt(i).toASN1Primitive() instanceof ASN1Integer n) nonce = n.getValue();
//         }
//         if (expectedNonce != null && !expectedNonce.equals(nonce)) {
//             throw fail("Timestamp nonce mismatch (replayed or forged response)");
//         }

//         // ---- SignerInfo
//         ASN1Sequence si = ASN1Sequence.getInstance(signerInfos.getObjectAt(0));
//         if (si.size() < 6) throw fail("Malformed SignerInfo");
//         ASN1Primitive sid = si.getObjectAt(1).toASN1Primitive();
//         String digestOid = oid(ASN1Sequence.getInstance(si.getObjectAt(2)).getObjectAt(0));
//         ASN1TaggedObject signedAttrsTagged = ASN1TaggedObject.getInstance(si.getObjectAt(3));
//         if (!signedAttrsTagged.hasContextTag(0)) throw fail("Signed attributes are required");
//         ASN1Set signedAttrs = ASN1Set.getInstance(signedAttrsTagged, false);
//         ASN1Sequence sigAlgSeq = ASN1Sequence.getInstance(si.getObjectAt(4));
//         String sigAlgOid = oid(sigAlgSeq.getObjectAt(0));
//         byte[] sigValue = ASN1OctetString.getInstance(si.getObjectAt(5)).getOctets();

//         X509Certificate tsa = findSigner(sid, pool);
//         if (tsa == null) throw fail("TSA certificate not found in token");

//         // ---- Signed attributes
//         Map<String, ASN1Set> attrs = new HashMap<>();
//         for (var e : signedAttrs) {
//             ASN1Sequence a = ASN1Sequence.getInstance(e);
//             if (attrs.put(oid(a.getObjectAt(0)), ASN1Set.getInstance(a.getObjectAt(1))) != null) {
//                 throw fail("Duplicate signed attribute");
//             }
//         }
//         ASN1Set ct = attrs.get(OID_ATTR_CONTENT_TYPE);
//         if (ct == null || ct.size() != 1 || !OID_TST_INFO.equals(oid(ct.getObjectAt(0)))) {
//             throw fail("Bad content-type attribute");
//         }
//         ASN1Set md = attrs.get(OID_ATTR_MESSAGE_DIGEST);
//         if (md == null || md.size() != 1) throw fail("Missing message-digest attribute");
//         byte[] declared = ASN1OctetString.getInstance(md.getObjectAt(0)).getOctets();
//         if (!MessageDigest.isEqual(declared, MessageDigest.getInstance(jcaDigest(digestOid)).digest(tstBytes))) {
//             throw fail("Message digest does not match TSTInfo");
//         }
//         checkEssBinding(attrs, tsa);

//         // ---- CMS signature over the DER encoding of the signed attributes (with the SET tag)
//         PublicKey key = tsa.getPublicKey();
//         checkTsaKeyStrength(key);
//         Signature sig = Signature.getInstance(jcaSignature(sigAlgOid, digestOid));
//         sig.initVerify(key);
//         sig.update(signedAttrs.getEncoded(ASN1Encoding.DER));
//         boolean ok;
//         try {
//             ok = sig.verify(sigValue);
//         } catch (java.security.SignatureException e) {
//             ok = false;
//         }
//         if (!ok) throw fail("Timestamp signature is INVALID");

//         // ---- TSA certificate: dedicated, critical EKU, and trusted at genTime
//         List<String> eku = tsa.getExtendedKeyUsage();
//         if (eku == null || !eku.contains(OID_EKU_TIMESTAMPING)
//                 || tsa.getCriticalExtensionOIDs() == null
//                 || !tsa.getCriticalExtensionOIDs().contains("2.5.29.37")) {
//             throw fail("TSA certificate lacks the critical timeStamping extended key usage");
//         }
//         TrustValidator.validate(orderChain(tsa, pool), tsaAnchors, genTime);

//         return new Result(genTime, tsa.getSubjectX500Principal().getName());
//     }

//     // ------------------------------------------------------------------ helpers

//     private static Verifier.VerificationException fail(String m) {
//         return new Verifier.VerificationException(m);
//     }

//     private static String oid(Object o) {
//         return ASN1ObjectIdentifier.getInstance(o).getId();
//     }

//     /** Content of an EXPLICIT [tag] wrapper. */
//     private static org.bouncycastle.asn1.ASN1Object explicit(Object o, int tag) {
//         ASN1TaggedObject t = ASN1TaggedObject.getInstance(o);
//         if (!t.hasContextTag(tag)) throw new IllegalArgumentException("unexpected tag");
//         return t.getExplicitBaseObject().toASN1Primitive();
//     }

//     private static X509Certificate findSigner(ASN1Primitive sid, List<X509Certificate> pool) throws IOException {
//         for (X509Certificate c : pool) {
//             if (sid instanceof ASN1Sequence iss) { // IssuerAndSerialNumber
//                 byte[] issuerDer = iss.getObjectAt(0).toASN1Primitive().getEncoded(ASN1Encoding.DER);
//                 BigInteger serial = ASN1Integer.getInstance(iss.getObjectAt(1)).getValue();
//                 if (c.getSerialNumber().equals(serial)
//                         && java.util.Arrays.equals(c.getIssuerX500Principal().getEncoded(), issuerDer)) {
//                     return c;
//                 }
//             } else { // [0] SubjectKeyIdentifier
//                 byte[] ext = c.getExtensionValue("2.5.29.14");
//                 if (ext == null) continue;
//                 byte[] ski = ASN1OctetString.getInstance(
//                         ASN1OctetString.getInstance(ext).getOctets()).getOctets();
//                 byte[] wanted = ASN1OctetString.getInstance(ASN1TaggedObject.getInstance(sid), false).getOctets();
//                 if (MessageDigest.isEqual(ski, wanted)) return c;
//             }
//         }
//         return null;
//     }

//     /** RFC 3161 / RFC 5035: the signed attributes must name the TSA certificate by hash. */
//     private static void checkEssBinding(Map<String, ASN1Set> attrs, X509Certificate tsa)
//             throws IOException, GeneralSecurityException, Verifier.VerificationException {
//         ASN1Set v2 = attrs.get(OID_ESS_CERT_V2);
//         ASN1Set v1 = attrs.get(OID_ESS_CERT_V1);
//         if (v2 == null && v1 == null) throw fail("Missing signing-certificate attribute");

//         String hashName = "SHA-1";
//         ASN1Sequence set = ASN1Sequence.getInstance(v2 != null ? v2.getObjectAt(0) : v1.getObjectAt(0));
//         ASN1Sequence certs = ASN1Sequence.getInstance(set.getObjectAt(0));
//         ASN1Sequence first = ASN1Sequence.getInstance(certs.getObjectAt(0));
//         int idx = 0;
//         if (v2 != null) {
//             hashName = "SHA-256"; // default
//             if (first.getObjectAt(0).toASN1Primitive() instanceof ASN1Sequence alg) {
//                 hashName = jcaDigest(oid(alg.getObjectAt(0)));
//                 idx = 1;
//             }
//         }
//         byte[] certHash = ASN1OctetString.getInstance(first.getObjectAt(idx)).getOctets();
//         if (!MessageDigest.isEqual(certHash, MessageDigest.getInstance(hashName).digest(tsa.getEncoded()))) {
//             throw fail("TSA certificate does not match the signing-certificate attribute");
//         }
//     }

//     static List<X509Certificate> orderChain(X509Certificate leaf, List<X509Certificate> pool) {
//         List<X509Certificate> chain = new ArrayList<>();
//         chain.add(leaf);
//         X509Certificate current = leaf;
//         for (int guard = 0; guard < pool.size(); guard++) {
//             X509Certificate next = null;
//             for (X509Certificate c : pool) {
//                 if (!chain.contains(c)
//                         && c.getSubjectX500Principal().equals(current.getIssuerX500Principal())) {
//                     next = c;
//                     break;
//                 }
//             }
//             if (next == null) break;
//             chain.add(next);
//             current = next;
//         }
//         return chain;
//     }

//     private static String jcaDigest(String oid) throws GeneralSecurityException {
//         return switch (oid) {
//             case OID_SHA256 -> "SHA-256";
//             case OID_SHA384 -> "SHA-384";
//             case OID_SHA512 -> "SHA-512";
//             default -> throw new GeneralSecurityException("Unsupported digest algorithm in timestamp");
//         };
//     }

//     private static String jcaSignature(String sigOid, String digestOid) throws GeneralSecurityException {
//         return switch (sigOid) {
//             case "1.2.840.10045.4.3.2" -> "SHA256withECDSA";
//             case "1.2.840.10045.4.3.3" -> "SHA384withECDSA";
//             case "1.2.840.10045.4.3.4" -> "SHA512withECDSA";
//             case "1.2.840.113549.1.1.11" -> "SHA256withRSA";
//             case "1.2.840.113549.1.1.12" -> "SHA384withRSA";
//             case "1.2.840.113549.1.1.13" -> "SHA512withRSA";
//             case "1.2.840.113549.1.1.1" -> jcaDigest(digestOid).replace("-", "") + "withRSA";
//             default -> throw new GeneralSecurityException("Unsupported signature algorithm in timestamp");
//         };
//     }

//     private static void checkTsaKeyStrength(PublicKey key) throws GeneralSecurityException {
//         if (key instanceof RSAPublicKey r && r.getModulus().bitLength() >= MIN_TSA_RSA_BITS) return;
//         if (key instanceof ECPublicKey e && e.getParams().getOrder().bitLength() >= MIN_TSA_EC_BITS) return;
//         throw new GeneralSecurityException("TSA key is too weak or unsupported");
//     }
// }


package com.docsign;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;

/**
 * Strict verifier for RFC 3161 time-stamp tokens (CMS SignedData wrapping a TSTInfo).
 * Uses only the Bouncy Castle ASN.1 parser; all cryptography and certificate handling is done by the JDK.
 *
 * A token is accepted only if: the imprint matches, the CMS signature is valid, the signed attributes bind the
 * TSTInfo and the TSA certificate (ESS), the TSA certificate carries the critical id-kp-timeStamping EKU, and the
 * TSA chain is trusted at the time the token states (genTime).
 */
final class TimestampVerifier {

    record Result(Instant genTime, String tsaSubject) {}

    static final String OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
    static final String OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
    static final String OID_ATTR_CONTENT_TYPE = "1.2.840.113549.1.9.3";
    static final String OID_ATTR_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
    static final String OID_ESS_CERT_V1 = "1.2.840.113549.1.9.16.2.12";
    static final String OID_ESS_CERT_V2 = "1.2.840.113549.1.9.16.2.47";
    static final String OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.8";
    static final String OID_SHA256 = "2.16.840.1.101.3.4.2.1";
    static final String OID_SHA384 = "2.16.840.1.101.3.4.2.2";
    static final String OID_SHA512 = "2.16.840.1.101.3.4.2.3";

    private static final int MIN_TSA_RSA_BITS = KeyPolicy.MIN_RSA_BITS;
    private static final int MIN_TSA_EC_BITS = KeyPolicy.MIN_EC_BITS;

    private TimestampVerifier() {}

    /**
     * @param expectedImprint SHA-256 hash that the token must cover
     * @param expectedNonce   nonce of the request, or null when verifying a stored token
     */
    static Result verify(byte[] tokenDer, byte[] expectedImprint, BigInteger expectedNonce,
                         List<X509Certificate> tsaAnchors)
            throws Verifier.VerificationException, GeneralSecurityException {
        try {
            return doVerify(tokenDer, expectedImprint, expectedNonce, tsaAnchors);
        } catch (IOException | ParseException | RuntimeException e) {
            // Any parsing failure of untrusted ASN.1 (IllegalArgument, ClassCast, IndexOutOfBounds, ...)
            throw new Verifier.VerificationException("Malformed timestamp token");
        }
    }

    private static Result doVerify(byte[] tokenDer, byte[] expectedImprint, BigInteger expectedNonce,
                                   List<X509Certificate> tsaAnchors)
            throws IOException, ParseException, GeneralSecurityException, Verifier.VerificationException {

        // ---- ContentInfo / SignedData
        ASN1Sequence ci = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(tokenDer));
        if (ci.size() != 2 || !OID_SIGNED_DATA.equals(oid(ci.getObjectAt(0)))) {
            throw fail("Timestamp is not a CMS SignedData");
        }
        ASN1Sequence sd = ASN1Sequence.getInstance(explicit(ci.getObjectAt(1), 0));
        if (sd.size() < 5) throw fail("Malformed SignedData");

        ASN1Sequence encap = ASN1Sequence.getInstance(sd.getObjectAt(2));
        if (!OID_TST_INFO.equals(oid(encap.getObjectAt(0))) || encap.size() != 2) {
            throw fail("Timestamp does not contain a TSTInfo");
        }
        byte[] tstBytes = ASN1OctetString.getInstance(explicit(encap.getObjectAt(1), 0)).getOctets();

        List<X509Certificate> pool = new ArrayList<>();
        for (int i = 3; i < sd.size() - 1; i++) {
            ASN1TaggedObject t = ASN1TaggedObject.getInstance(sd.getObjectAt(i));
            if (t.hasContextTag(0)) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                for (var e : ASN1Set.getInstance(t, false)) {
                    if (e.toASN1Primitive() instanceof ASN1Sequence cert) {
                        pool.add((X509Certificate) cf.generateCertificate(
                                new ByteArrayInputStream(cert.getEncoded(ASN1Encoding.DER))));
                    }
                }
            }
        }
        ASN1Set signerInfos = ASN1Set.getInstance(sd.getObjectAt(sd.size() - 1));
        if (signerInfos.size() != 1) throw fail("Exactly one signer is required");

        // ---- TSTInfo: imprint, nonce, time
        ASN1Sequence tst = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(tstBytes));
        if (!BigInteger.ONE.equals(ASN1Integer.getInstance(tst.getObjectAt(0)).getValue())) {
            throw fail("Unsupported TSTInfo version");
        }
        ASN1Sequence imprint = ASN1Sequence.getInstance(tst.getObjectAt(2));
        String imprintAlg = oid(ASN1Sequence.getInstance(imprint.getObjectAt(0)).getObjectAt(0));
        byte[] imprintHash = ASN1OctetString.getInstance(imprint.getObjectAt(1)).getOctets();
        if (!OID_SHA256.equals(imprintAlg) || !MessageDigest.isEqual(imprintHash, expectedImprint)) {
            throw fail("Timestamp does not cover this signature");
        }
        Instant genTime = ASN1GeneralizedTime.getInstance(tst.getObjectAt(4)).getDate().toInstant();
        BigInteger nonce = null;
        for (int i = 5; i < tst.size(); i++) {
            if (tst.getObjectAt(i).toASN1Primitive() instanceof ASN1Integer n) nonce = n.getValue();
        }
        if (expectedNonce != null && !expectedNonce.equals(nonce)) {
            throw fail("Timestamp nonce mismatch (replayed or forged response)");
        }

        // ---- SignerInfo
        ASN1Sequence si = ASN1Sequence.getInstance(signerInfos.getObjectAt(0));
        if (si.size() < 6) throw fail("Malformed SignerInfo");
        ASN1Primitive sid = si.getObjectAt(1).toASN1Primitive();
        String digestOid = oid(ASN1Sequence.getInstance(si.getObjectAt(2)).getObjectAt(0));
        ASN1TaggedObject signedAttrsTagged = ASN1TaggedObject.getInstance(si.getObjectAt(3));
        if (!signedAttrsTagged.hasContextTag(0)) throw fail("Signed attributes are required");
        ASN1Set signedAttrs = ASN1Set.getInstance(signedAttrsTagged, false);
        ASN1Sequence sigAlgSeq = ASN1Sequence.getInstance(si.getObjectAt(4));
        String sigAlgOid = oid(sigAlgSeq.getObjectAt(0));
        byte[] sigValue = ASN1OctetString.getInstance(si.getObjectAt(5)).getOctets();

        X509Certificate tsa = findSigner(sid, pool);
        if (tsa == null) throw fail("TSA certificate not found in token");

        // ---- Signed attributes
        Map<String, ASN1Set> attrs = new HashMap<>();
        for (var e : signedAttrs) {
            ASN1Sequence a = ASN1Sequence.getInstance(e);
            if (attrs.put(oid(a.getObjectAt(0)), ASN1Set.getInstance(a.getObjectAt(1))) != null) {
                throw fail("Duplicate signed attribute");
            }
        }
        ASN1Set ct = attrs.get(OID_ATTR_CONTENT_TYPE);
        if (ct == null || ct.size() != 1 || !OID_TST_INFO.equals(oid(ct.getObjectAt(0)))) {
            throw fail("Bad content-type attribute");
        }
        ASN1Set md = attrs.get(OID_ATTR_MESSAGE_DIGEST);
        if (md == null || md.size() != 1) throw fail("Missing message-digest attribute");
        byte[] declared = ASN1OctetString.getInstance(md.getObjectAt(0)).getOctets();
        if (!MessageDigest.isEqual(declared, MessageDigest.getInstance(jcaDigest(digestOid)).digest(tstBytes))) {
            throw fail("Message digest does not match TSTInfo");
        }
        checkEssBinding(attrs, tsa);

        // ---- CMS signature over the DER encoding of the signed attributes (with the SET tag)
        PublicKey key = tsa.getPublicKey();
        checkTsaKeyStrength(key);
        Signature sig = Signature.getInstance(jcaSignature(sigAlgOid, digestOid));
        sig.initVerify(key);
        sig.update(signedAttrs.getEncoded(ASN1Encoding.DER));
        boolean ok;
        try {
            ok = sig.verify(sigValue);
        } catch (java.security.SignatureException e) {
            ok = false;
        }
        if (!ok) throw fail("Timestamp signature is INVALID");

        // ---- TSA certificate: dedicated, critical EKU, and trusted at genTime
        List<String> eku = tsa.getExtendedKeyUsage();
        if (eku == null || !eku.contains(OID_EKU_TIMESTAMPING)
                || tsa.getCriticalExtensionOIDs() == null
                || !tsa.getCriticalExtensionOIDs().contains("2.5.29.37")) {
            throw fail("TSA certificate lacks the critical timeStamping extended key usage");
        }
        TrustValidator.validate(orderChain(tsa, pool), tsaAnchors, genTime);

        return new Result(genTime, tsa.getSubjectX500Principal().getName());
    }

    // ------------------------------------------------------------------ helpers

    private static Verifier.VerificationException fail(String m) {
        return new Verifier.VerificationException(m);
    }

    private static String oid(Object o) {
        return ASN1ObjectIdentifier.getInstance(o).getId();
    }

    /** Content of an EXPLICIT [tag] wrapper. */
    private static org.bouncycastle.asn1.ASN1Object explicit(Object o, int tag) {
        ASN1TaggedObject t = ASN1TaggedObject.getInstance(o);
        if (!t.hasContextTag(tag)) throw new IllegalArgumentException("unexpected tag");
        return t.getExplicitBaseObject().toASN1Primitive();
    }

    private static X509Certificate findSigner(ASN1Primitive sid, List<X509Certificate> pool) throws IOException {
        for (X509Certificate c : pool) {
            if (sid instanceof ASN1Sequence iss) { // IssuerAndSerialNumber
                byte[] issuerDer = iss.getObjectAt(0).toASN1Primitive().getEncoded(ASN1Encoding.DER);
                BigInteger serial = ASN1Integer.getInstance(iss.getObjectAt(1)).getValue();
                if (c.getSerialNumber().equals(serial)
                        && java.util.Arrays.equals(c.getIssuerX500Principal().getEncoded(), issuerDer)) {
                    return c;
                }
            } else { // [0] SubjectKeyIdentifier
                byte[] ext = c.getExtensionValue("2.5.29.14");
                if (ext == null) continue;
                byte[] ski = ASN1OctetString.getInstance(
                        ASN1OctetString.getInstance(ext).getOctets()).getOctets();
                byte[] wanted = ASN1OctetString.getInstance(ASN1TaggedObject.getInstance(sid), false).getOctets();
                if (MessageDigest.isEqual(ski, wanted)) return c;
            }
        }
        return null;
    }

    /** RFC 3161 / RFC 5035: the signed attributes must name the TSA certificate by hash. */
    private static void checkEssBinding(Map<String, ASN1Set> attrs, X509Certificate tsa)
            throws IOException, GeneralSecurityException, Verifier.VerificationException {
        ASN1Set v2 = attrs.get(OID_ESS_CERT_V2);
        ASN1Set v1 = attrs.get(OID_ESS_CERT_V1);
        if (v2 == null && v1 == null) throw fail("Missing signing-certificate attribute");

        String hashName = "SHA-256";
        ASN1Sequence set = ASN1Sequence.getInstance(v2 != null ? v2.getObjectAt(0) : v1.getObjectAt(0));
        ASN1Sequence certs = ASN1Sequence.getInstance(set.getObjectAt(0));
        ASN1Sequence first = ASN1Sequence.getInstance(certs.getObjectAt(0));
        int idx = 0;
        if (v2 != null) {
            if (first.getObjectAt(0).toASN1Primitive() instanceof ASN1Sequence alg) {
                hashName = jcaDigest(oid(alg.getObjectAt(0)));
                idx = 1;
            }
        } else {
            throw fail("Legacy SHA-1 ESSCertIDv1 is not permitted");
        }
        byte[] certHash = ASN1OctetString.getInstance(first.getObjectAt(idx)).getOctets();
        if (!MessageDigest.isEqual(certHash, MessageDigest.getInstance(hashName).digest(tsa.getEncoded()))) {
            throw fail("TSA certificate does not match the signing-certificate attribute");
        }
    }

    static List<X509Certificate> orderChain(X509Certificate leaf, List<X509Certificate> pool) {
        List<X509Certificate> chain = new ArrayList<>();
        chain.add(leaf);
        X509Certificate current = leaf;
        for (int guard = 0; guard < pool.size(); guard++) {
            X509Certificate next = null;
            for (X509Certificate c : pool) {
                if (!chain.contains(c)
                        && c.getSubjectX500Principal().equals(current.getIssuerX500Principal())) {
                    next = c;
                    break;
                }
            }
            if (next == null) break;
            chain.add(next);
            current = next;
        }
        return chain;
    }

    private static String jcaDigest(String oid) throws GeneralSecurityException {
        return switch (oid) {
            case OID_SHA256 -> "SHA-256";
            case OID_SHA384 -> "SHA-384";
            case OID_SHA512 -> "SHA-512";
            default -> throw new GeneralSecurityException("Unsupported or weak digest algorithm in timestamp");
        };
    }

    private static String jcaSignature(String sigOid, String digestOid) throws GeneralSecurityException {
        return switch (sigOid) {
            case "1.2.840.10045.4.3.2" -> "SHA256withECDSA";
            case "1.2.840.10045.4.3.3" -> "SHA384withECDSA";
            case "1.2.840.10045.4.3.4" -> "SHA512withECDSA";
            case "1.2.840.113549.1.1.11" -> "SHA256withRSA";
            case "1.2.840.113549.1.1.12" -> "SHA384withRSA";
            case "1.2.840.113549.1.1.13" -> "SHA512withRSA";
            case "1.2.840.113549.1.1.1" -> jcaDigest(digestOid).replace("-", "") + "withRSA";
            default -> throw new GeneralSecurityException("Unsupported signature algorithm in timestamp");
        };
    }

    private static void checkTsaKeyStrength(PublicKey key) throws GeneralSecurityException {
        if (key instanceof RSAPublicKey r && r.getModulus().bitLength() >= MIN_TSA_RSA_BITS) return;
        if (key instanceof ECPublicKey e && e.getParams().getOrder().bitLength() >= MIN_TSA_EC_BITS) return;
        throw new GeneralSecurityException("TSA key is too weak or unsupported");
    }
}