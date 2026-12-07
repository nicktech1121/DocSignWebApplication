package com.docsign;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;

/** RFC 3161 client. A token is returned only after it has been fully verified. */
final class TimestampClient {

    private static final int MAX_RESPONSE_BYTES = 256 * 1024;
    private static final SecureRandom RANDOM = new SecureRandom();

    private TimestampClient() {}

    /** SHA-256 imprint used for timestamping a signature value. */
    static byte[] imprintOf(byte[] signatureValue) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(signatureValue);
    }

    static byte[] stamp(URI tsa, byte[] signatureValue, List<X509Certificate> tsaAnchors)
            throws IOException, GeneralSecurityException, Verifier.VerificationException {

        String scheme = tsa.getScheme();
        if (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) {
            throw new IOException("TSA URL must be http or https");
        }
        byte[] imprint = imprintOf(signatureValue);
        BigInteger nonce = new BigInteger(1, randomBytes(8));

        // TimeStampReq ::= SEQUENCE { version 1, messageImprint, nonce, certReq TRUE }
        ASN1Primitive request = new DERSequence(new ASN1Encodable[] {
                new ASN1Integer(1),
                new DERSequence(new ASN1Encodable[] {
                        new DERSequence(new ASN1Encodable[] {
                                new ASN1ObjectIdentifier(TimestampVerifier.OID_SHA256), DERNull.INSTANCE }),
                        new DEROctetString(imprint) }),
                new ASN1Integer(nonce),
                ASN1Boolean.TRUE });

        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        HttpRequest req = HttpRequest.newBuilder(tsa)
                .timeout(Duration.ofSeconds(30))
                .header("Content-Type", "application/timestamp-query")
                .header("Accept", "application/timestamp-reply")
                .POST(HttpRequest.BodyPublishers.ofByteArray(request.getEncoded(ASN1Encoding.DER)))
                .build();

        byte[] body;
        try {
            HttpResponse<InputStream> resp = client.send(req, HttpResponse.BodyHandlers.ofInputStream());
            if (resp.statusCode() != 200) {
                throw new IOException("TSA returned HTTP " + resp.statusCode());
            }
            try (InputStream in = resp.body()) {
                body = in.readNBytes(MAX_RESPONSE_BYTES + 1);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while contacting the TSA");
        }
        if (body.length > MAX_RESPONSE_BYTES) throw new IOException("TSA response too large");

        byte[] token;
        try {
            ASN1Sequence resp = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(body));
            int status = ASN1Integer.getInstance(
                    ASN1Sequence.getInstance(resp.getObjectAt(0)).getObjectAt(0)).intValueExact();
            if (status != 0 && status != 1) throw new IOException("TSA refused the request (status " + status + ")");
            if (resp.size() < 2) throw new IOException("TSA response contains no token");
            token = resp.getObjectAt(1).toASN1Primitive().getEncoded(ASN1Encoding.DER);
        } catch (IllegalArgumentException | ClassCastException | ArithmeticException e) {
            throw new IOException("Malformed TSA response");
        }

        // Never embed a token we could not verify ourselves (imprint, nonce, signature, TSA trust)
        TimestampVerifier.verify(token, imprint, nonce, tsaAnchors);
        return token;
    }

    private static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }
}
