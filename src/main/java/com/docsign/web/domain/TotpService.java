package com.docsign.web.domain;

import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Time-based one-time passwords (RFC 6238: HMAC-SHA1, 30 s steps, 6 digits), compatible with authenticator apps. */
public final class TotpService {

    public static final int STEP_SECONDS = 30;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** New random 160-bit secret, Base32 encoded. */
    public String generateSecret() {
        byte[] s = new byte[20];
        RANDOM.nextBytes(s);
        return Base32.encode(s);
    }

    public String otpAuthUri(String issuer, String account, String secretBase32) {
        String label = enc(issuer) + ":" + enc(account);
        return "otpauth://totp/" + label + "?secret=" + secretBase32 + "&issuer=" + enc(issuer)
                + "&algorithm=SHA1&digits=6&period=" + STEP_SECONDS;
    }

    /** Code for a given time step (exposed for tests). */
    public String code(String secretBase32, long step, int digits) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(Base32.decode(secretBase32), "HmacSHA1"));
            byte[] h = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
            int off = h[h.length - 1] & 0x0F;
            int bin = ((h[off] & 0x7F) << 24) | ((h[off + 1] & 0xFF) << 16) | ((h[off + 2] & 0xFF) << 8) | (h[off + 3] & 0xFF);
            long mod = 1;
            for (int i = 0; i < digits; i++) mod *= 10;
            return String.format("%0" + digits + "d", bin % mod);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Checks a 6-digit code with a tolerance of one step either side (clock drift).
     * @return the matching time step, or -1 when the code is wrong. The caller must refuse a step that was already used.
     */
    public long verify(String secretBase32, String userCode, long nowMillis) {
        if (userCode == null) return -1;
        String c = userCode.replace(" ", "").trim();
        if (!c.matches("[0-9]{6}")) return -1;
        long current = nowMillis / 1000 / STEP_SECONDS;
        long found = -1;
        for (long s = current - 1; s <= current + 1; s++) {
            // constant-time comparison, no early exit
            if (java.security.MessageDigest.isEqual(code(secretBase32, s, 6).getBytes(StandardCharsets.US_ASCII),
                    c.getBytes(StandardCharsets.US_ASCII))) {
                found = s;
            }
        }
        return found;
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
