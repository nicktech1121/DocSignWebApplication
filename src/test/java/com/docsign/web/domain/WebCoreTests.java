
package com.docsign.web.domain;

import com.docsign.DocSignCore;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;

/**
 * Plain-Java test suite for the cryptographic core and the business rules (no Spring needed).
 * Run: java -cp ... com.docsign.web.domain.WebCoreTests   (exit code 0 = everything passed)
 */
public final class WebCoreTests {

    private static int passed, failed;
    private static Path dir;
    private static final String PW = "orgpass-12345";

    interface Body { void run() throws Exception; }

    static void test(String name, Body b) {
        try { b.run(); passed++; System.out.println("  PASS  " + name); }
        catch (Throwable t) { failed++; System.out.println("  FAIL  " + name + "  -> " + t); t.printStackTrace(System.out); }
    }

    static void check(boolean c, String m) { if (!c) throw new AssertionError(m); }
    static void eq(Object a, Object b, String m) { if (!Objects.equals(a, b)) throw new AssertionError(m + ": expected " + b + " but was " + a); }

    // ---------------------------------------------------------------- fixtures
    static void keytool(String... args) throws Exception {
        List<String> cmd = new ArrayList<>();
        boolean win = System.getProperty("os.name").toLowerCase().contains("win");
        cmd.add(Path.of(System.getProperty("java.home"), "bin", win ? "keytool.exe" : "keytool").toString());
        cmd.addAll(Arrays.asList(args));
        Process p = new ProcessBuilder(cmd).directory(dir.toFile()).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) throw new IllegalStateException("keytool: " + out);
    }

    static Path genKey(String name, String... extra) throws Exception {
        List<String> a = new ArrayList<>(List.of("-genkeypair", "-alias", "k", "-keystore", name + ".p12", "-storetype", "PKCS12",
                "-storepass", PW, "-keypass", PW, "-dname", "CN=" + name + ",O=Demo"));
        a.addAll(Arrays.asList(extra));
        keytool(a.toArray(new String[0]));
        return dir.resolve(name + ".p12");
    }

    static final String[] EC = {"-keyalg", "EC", "-groupname", "secp384r1", "-sigalg", "SHA384withECDSA", "-validity", "365",
            "-ext", "KeyUsage=digitalSignature"};

    static byte[] newPdf(String text) throws Exception {
        try (PDDocument d = new PDDocument()) {
            PDPage p = new PDPage();
            d.addPage(p);
            try (PDPageContentStream cs = new PDPageContentStream(d, p)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
                cs.newLineAtOffset(72, 700);
                cs.showText(text);
                cs.endText();
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            d.save(out);
            return out.toByteArray();
        }
    }

    /** What an attacker does: add content in a NEW revision, leaving the signed bytes untouched. */
    static byte[] incrementalTamper(byte[] signed) throws Exception {
        try (PDDocument d = Loader.loadPDF(signed)) {
            PDPage p = d.getPage(0);
            try (PDPageContentStream cs = new PDPageContentStream(d, p, PDPageContentStream.AppendMode.APPEND, false, true)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 14);
                cs.newLineAtOffset(72, 600);
                cs.showText("ADDED AFTER SIGNING");
                cs.endText();
            }
            p.getCOSObject().setNeedToBeUpdated(true);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            d.saveIncremental(out);
            return out.toByteArray();
        }
    }

    static boolean contains(byte[] hay, String needle) {
        return new String(hay, StandardCharsets.ISO_8859_1).contains(needle);
    }

    // ---- in-memory ports
    static final class MemUsers implements UserDirectory {
        final Map<String, UserAccount> m = new LinkedHashMap<>();
        long ids = 1;
        public Optional<UserAccount> findByUsername(String u) { return Optional.ofNullable(m.get(u)); }
        public UserAccount save(UserAccount u) { if (u.getId() == null) u.setId(ids++); m.put(u.getUsername(), u); return u; }
        public List<UserAccount> findAll() { return new ArrayList<>(m.values()); }
        public long countActiveAdmins() { return m.values().stream().filter(x -> x.isEnabled() && x.getRole() == Role.ADMIN).count(); }
        public long count() { return m.size(); }
    }

    static final class MemRegistry implements SignatureRegistry {
        final List<SignedDocument> all = new ArrayList<>();
        public SignedDocument save(SignedDocument d) { if (!all.contains(d)) all.add(d); return d; }
        public Optional<SignedDocument> findByRef(String r) { return all.stream().filter(x -> r.equals(x.getRef())).findFirst(); }
        public Optional<SignedDocument> findLatestBySha256(String s) {
            return all.stream().filter(x -> s.equals(x.getSha256())).reduce((a, b) -> b);
        }
        public List<SignedDocument> recent(int max) { return all; }
        public List<SignedDocument> recentBy(String u, int max) { return all.stream().filter(x -> u.equals(x.getSignedBy())).toList(); }

        @Override
        public List<SignedDocument> recentByOrg(String orgCode, int max) {
            if (orgCode == null || orgCode.isBlank()) {
                return List.of();
            }
            String target = orgCode.trim().toUpperCase(Locale.ROOT);
            int limit = Math.max(1, max);
            return all.stream()
                    .filter(d -> target.equalsIgnoreCase(d.getOrgCode()))
                    .sorted((a, b) -> b.getSignedAt().compareTo(a.getSignedAt()))
                    .limit(limit)
                    .toList();
        }
    }

    /** Test-only hasher (PBKDF2 with few iterations: fast). The application uses BCrypt. */
    static final class TestHasher implements PasswordHasher {
        public String hash(String raw) { return derive(raw, "fixedsalt"); }
        public boolean matches(String raw, String hash) { return hash != null && hash.equals(derive(raw, "fixedsalt")); }
        static String derive(String raw, String salt) {
            try {
                KeySpec spec = new PBEKeySpec(raw.toCharArray(), salt.getBytes(StandardCharsets.UTF_8), 1000, 256);
                return Base32.encode(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded());
            } catch (Exception e) { throw new IllegalStateException(e); }
        }
    }

    // ------------------------------------------------------------------- main
    public static void main(String[] args) throws Exception {
        dir = Files.createTempDirectory("docsign-web-test");
        Path orgKs = genKey("org", EC);
        Path otherKs = genKey("attacker", EC);
        Path weakKs = genKey("weak", "-keyalg", "RSA", "-keysize", "2048", "-validity", "365");
        Path expiredKs = genKey("expired", "-keyalg", "EC", "-groupname", "secp384r1", "-startdate", "2020/01/01 00:00:00",
                "-validity", "30", "-ext", "KeyUsage=digitalSignature");
        char[] pw = PW.toCharArray();
        DocSignCore.OrgIdentity org = DocSignCore.loadIdentity(orgKs, pw.clone(), null);
        DocSignCore.loadIdentity(otherKs, pw.clone(), null);
        List<java.security.cert.X509Certificate> anchors = List.of(org.leaf());
        byte[] pdf = newPdf("Contrat original");
        byte[] signed = DocSignCore.signPdf(orgKs, pw.clone(), null, pdf);

        System.out.println("PDF signature: verification of a public document");
        test("A genuine signed PDF is AUTHENTIC and the original bytes are untouched", () -> {
            eq(DocSignCore.verifyPdf(signed, anchors, Instant.now()).verdict(), DocSignCore.Verdict.AUTHENTIC, "verdict");
            check(Arrays.equals(pdf, 0, pdf.length, signed, 0, pdf.length), "original must stay a prefix");
        });
        test("Content added after signing (incremental update) is detected", () -> {
            byte[] t = incrementalTamper(signed);
            check(t.length > signed.length && contains(t, "ADDED AFTER SIGNING"), "attack file must really contain the new text");
            check(Arrays.equals(signed, 0, signed.length, t, 0, signed.length), "signed bytes untouched by the attack");
            eq(DocSignCore.verifyPdf(t, anchors, Instant.now()).verdict(), DocSignCore.Verdict.MODIFIED_AFTER_SIGNING, "verdict");
        });
        test("Bytes appended after the signature are detected", () -> {
            byte[] t = Arrays.copyOf(signed, signed.length + 12);
            System.arraycopy("\n%% evil\n".getBytes(StandardCharsets.US_ASCII), 0, t, signed.length, 9);
            eq(DocSignCore.verifyPdf(t, anchors, Instant.now()).verdict(), DocSignCore.Verdict.MODIFIED_AFTER_SIGNING, "verdict");
        });
        test("A flipped byte inside the signed content makes the signature INVALID", () -> {
            byte[] t = signed.clone();
            int pos = new String(t, StandardCharsets.ISO_8859_1).indexOf("Contrat original");
            if (pos < 0) pos = 60;
            t[pos] ^= 0x01;
            DocSignCore.Verdict v = DocSignCore.verifyPdf(t, anchors, Instant.now()).verdict();
            check(v == DocSignCore.Verdict.INVALID, "verdict was " + v);
        });
        test("A PDF signed by somebody else is NOT_TRUSTED", () -> {
            byte[] s = DocSignCore.signPdf(otherKs, pw.clone(), null, pdf);
            eq(DocSignCore.verifyPdf(s, anchors, Instant.now()).verdict(), DocSignCore.Verdict.NOT_TRUSTED, "verdict");
        });
        test("Without any trusted certificate nothing is trusted", () ->
                eq(DocSignCore.verifyPdf(signed, List.of(), Instant.now()).verdict(), DocSignCore.Verdict.NOT_TRUSTED, "verdict"));
        test("The organisation's certificate is not valid 10 years later, nor before it existed", () -> {
            eq(DocSignCore.verifyPdf(signed, anchors, Instant.now().plus(Duration.ofDays(3650))).verdict(),
                    DocSignCore.Verdict.NOT_TRUSTED, "future");
            eq(DocSignCore.verifyPdf(signed, anchors, Instant.parse("2015-01-01T00:00:00Z")).verdict(),
                    DocSignCore.Verdict.NOT_TRUSTED, "past");
        });
        test("Unsigned PDF, non-PDF, truncated and garbage input never crash and are never accepted", () -> {
            check(DocSignCore.verifyPdf(pdf, anchors, Instant.now()).verdict() == DocSignCore.Verdict.INVALID, "unsigned");
            check(DocSignCore.verifyPdf("hello".getBytes(), anchors, Instant.now()).verdict() == DocSignCore.Verdict.INVALID, "text");
            check(DocSignCore.verifyPdf(new byte[0], anchors, Instant.now()).verdict() == DocSignCore.Verdict.INVALID, "empty");
            check(DocSignCore.verifyPdf(Arrays.copyOf(signed, signed.length / 2), anchors, Instant.now()).verdict()
                    != DocSignCore.Verdict.AUTHENTIC, "truncated");
            Random r = new Random(1);
            for (int i = 0; i < 40; i++) {
                byte[] g = new byte[2000];
                r.nextBytes(g);
                System.arraycopy("%PDF-1.7\n".getBytes(), 0, g, 0, 9);
                check(DocSignCore.verifyPdf(g, anchors, Instant.now()).verdict() == DocSignCore.Verdict.INVALID, "garbage " + i);
            }
            for (int i = 0; i < 40; i++) {
                byte[] c = signed.clone();
                for (int k = 0; k < 5; k++) c[r.nextInt(c.length)] ^= (byte) (1 + r.nextInt(255));
                DocSignCore.verifyPdf(c, anchors, Instant.now());
            }
        });
        test("Signing refuses a non-PDF through the PDF path, and a weak key at all", () -> {
            try { DocSignCore.signPdf(orgKs, pw.clone(), null, "x".getBytes()); throw new AssertionError("accepted"); }
            catch (java.io.IOException expected) { /* ok */ }
            try { DocSignCore.loadIdentity(weakKs, pw.clone(), null); throw new AssertionError("weak key accepted"); }
            catch (java.security.GeneralSecurityException expected) { /* ok */ }
            try { DocSignCore.signPdf(weakKs, pw.clone(), null, pdf); throw new AssertionError("weak key accepted"); }
            catch (java.security.GeneralSecurityException expected) { /* ok */ }
            try { DocSignCore.signPdf(expiredKs, pw.clone(), null, pdf); throw new AssertionError("expired accepted"); }
            catch (java.security.GeneralSecurityException expected) { /* ok */ }
        });

        System.out.println("\nDetached signatures (any other file)");
        byte[] doc = "Rapport confidentiel".getBytes(StandardCharsets.UTF_8);
        byte[] sig = DocSignCore.signDetached(orgKs, pw.clone(), null, doc);
        test("Detached signature verifies; modified document, other signer and garbage are refused", () -> {
            eq(DocSignCore.verifyDetached(doc, sig, anchors, Instant.now()).verdict(), DocSignCore.Verdict.AUTHENTIC, "genuine");
            eq(DocSignCore.verifyDetached("autre".getBytes(), sig, anchors, Instant.now()).verdict(), DocSignCore.Verdict.INVALID, "modified");
            byte[] s2 = DocSignCore.signDetached(otherKs, pw.clone(), null, doc);
            eq(DocSignCore.verifyDetached(doc, s2, anchors, Instant.now()).verdict(), DocSignCore.Verdict.NOT_TRUSTED, "other signer");
            eq(DocSignCore.verifyDetached(doc, new byte[500], anchors, Instant.now()).verdict(), DocSignCore.Verdict.INVALID, "garbage");
        });

        System.out.println("\nHelpers");
        test("QR code data URI is an SVG image", () -> {
            String uri = DocSignCore.qrSvgDataUri("otpauth://totp/Test:alice?secret=ABC&issuer=Test");
            check(uri.startsWith("data:image/svg+xml;base64,"), "prefix");
            String svg = new String(Base64.getDecoder().decode(uri.substring(26)), StandardCharsets.UTF_8);
            check(svg.contains("<path") && svg.startsWith("<svg"), "svg content");
        });
        test("Base32 matches RFC 4648 and round-trips", () -> {
            eq(Base32.encode("foobar".getBytes()), "MZXW6YTBOI", "foobar");
            eq(new String(Base32.decode("MZXW6YTBOI")), "foobar", "decode");
            byte[] r = new byte[37];
            new SecureRandom().nextBytes(r);
            check(Arrays.equals(r, Base32.decode(Base32.encode(r))), "roundtrip");
        });

        System.out.println("\nTwo-factor codes (RFC 6238 test vectors)");
        TotpService totp = new TotpService();
        String rfcSecret = Base32.encode("12345678901234567890".getBytes(StandardCharsets.US_ASCII));
        test("TOTP produces the RFC 6238 reference codes", () -> {
            eq(totp.code(rfcSecret, 59 / 30, 8), "94287082", "T=59");
            eq(totp.code(rfcSecret, 1111111109L / 30, 8), "07081804", "T=1111111109");
            eq(totp.code(rfcSecret, 1234567890L / 30, 8), "89005924", "T=1234567890");
            eq(totp.code(rfcSecret, 2000000000L / 30, 8), "69279037", "T=2000000000");
        });
        test("TOTP accepts one step of clock drift, rejects further, rejects malformed codes", () -> {
            long t0 = 1_700_000_010_000L;
            long step = t0 / 1000 / 30;
            String c = totp.code(rfcSecret, step, 6);
            eq(totp.verify(rfcSecret, c, t0), step, "now");
            eq(totp.verify(rfcSecret, c, t0 + 30_000), step, "+1 step");
            eq(totp.verify(rfcSecret, c, t0 - 30_000), step, "-1 step");
            eq(totp.verify(rfcSecret, c, t0 + 90_000), -1L, "+3 steps");
            eq(totp.verify(rfcSecret, "12345", t0), -1L, "short");
            eq(totp.verify(rfcSecret, "abcdef", t0), -1L, "letters");
            eq(totp.verify(rfcSecret, null, t0), -1L, "null");
        });
        test("Secrets are encrypted: round trip, random IV, tamper and wrong key detected", () -> {
            SecretCipher c1 = SecretCipher.fromBase64(SecretCipher.newBase64Key());
            String e1 = c1.encrypt("JBSWY3DPEHPK3PXP"), e2 = c1.encrypt("JBSWY3DPEHPK3PXP");
            eq(c1.decrypt(e1), "JBSWY3DPEHPK3PXP", "roundtrip");
            check(!e1.equals(e2), "IV must be random");
            check(!e1.contains("JBSWY3DP"), "plaintext must not appear");
            String bad = e1.substring(0, e1.length() - 4) + (e1.endsWith("AAAA") ? "BBBB" : "AAAA");
            try { c1.decrypt(bad); throw new AssertionError("tamper accepted"); } catch (IllegalArgumentException ok) { /* ok */ }
            try { SecretCipher.fromBase64(SecretCipher.newBase64Key()).decrypt(e1); throw new AssertionError("wrong key"); }
            catch (IllegalArgumentException ok) { /* ok */ }
            try { new SecretCipher(new byte[16]); throw new AssertionError("short key"); } catch (IllegalArgumentException ok) { /* ok */ }
        });

        System.out.println("\nBrute-force and abuse protection");
        test("Login guard blocks after repeated failures and releases later", () -> {
            LoginGuard g = new LoginGuard(5, Duration.ofMinutes(15));
            Instant t = Instant.parse("2026-01-01T10:00:00Z");
            for (int i = 0; i < 4; i++) g.recordFailure("alice", "1.2.3.4", t);
            check(!g.isBlocked("alice", "1.2.3.4", t), "4 failures: not blocked");
            g.recordFailure("alice", "1.2.3.4", t);
            check(g.isBlocked("alice", "1.2.3.4", t), "5 failures: blocked");
            check(!g.isBlocked("bob", "9.9.9.9", t), "other user and address unaffected");
            check(!g.isBlocked("alice", "1.2.3.4", t.plus(Duration.ofMinutes(16))), "released after the lock time");
        });
        test("Login guard: a flood from one address is blocked whatever the user names; success resets", () -> {
            LoginGuard g = new LoginGuard(5, Duration.ofMinutes(15));
            Instant t = Instant.parse("2026-01-01T10:00:00Z");
            for (int i = 0; i < 15; i++) g.recordFailure("user" + i, "6.6.6.6", t);
            check(g.isBlocked("brandnew", "6.6.6.6", t), "address blocked");
            g.recordFailure("carol", "5.5.5.5", t);
            g.recordSuccess("carol", "5.5.5.5");
            check(!g.isBlocked("carol", "5.5.5.5", t), "reset after success");
        });

        System.out.println("\nSummary: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}