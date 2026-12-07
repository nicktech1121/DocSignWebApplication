package com.docsign;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Detached signature container (.sig): a strict, line-based text format.
 * Parsing is whitelist-based with hard size limits (a .sig file is untrusted input).
 */
record SignatureFile(
        byte[] digest,
        long fileSize,
        Instant signedAt,
        String sigAlgorithm,
        List<byte[]> certChainDer,
        byte[] signature,
        byte[] timestamp) { // optional RFC 3161 token over the signature value (may be null)

    private static final String BEGIN = "-----BEGIN DOCSIGN SIGNATURE-----";
    private static final String END = "-----END DOCSIGN SIGNATURE-----";
    private static final String MAGIC = "DOCSIGN-V1";

    static final int MAX_SIG_FILE_BYTES = 128 * 1024;
    private static final int MAX_TIMESTAMP_BYTES = 48 * 1024;
    private static final int MAX_CERTS = 5;
    private static final int MAX_CERT_BYTES = 8 * 1024;
    private static final int MAX_SIGNATURE_BYTES = 1024;

    /** Canonical bytes that are actually signed. Unambiguous (length-prefixed) and domain-separated. */
    static byte[] signedPayload(byte[] digest, long fileSize, Instant signedAt,
                                String sigAlgorithm, byte[] leafCertSha256) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bos)) {
            field(out, MAGIC.getBytes(StandardCharsets.UTF_8));
            field(out, KeyPolicy.FILE_HASH.getBytes(StandardCharsets.UTF_8));
            field(out, digest);
            out.writeLong(fileSize);
            out.writeLong(signedAt.getEpochSecond());
            field(out, sigAlgorithm.getBytes(StandardCharsets.UTF_8));
            field(out, leafCertSha256);
        }
        return bos.toByteArray();
    }

    private static void field(DataOutputStream out, byte[] data) throws IOException {
        out.writeInt(data.length);
        out.write(data);
    }

    String serialize() {
        Base64.Encoder b64 = Base64.getEncoder();
        StringBuilder sb = new StringBuilder();
        sb.append(BEGIN).append('\n');
        sb.append("Version: 1\n");
        sb.append("Hash: ").append(KeyPolicy.FILE_HASH).append('\n');
        sb.append("Digest: ").append(b64.encodeToString(digest)).append('\n');
        sb.append("Size: ").append(fileSize).append('\n');
        sb.append("Signed-At: ").append(signedAt).append('\n');
        sb.append("Algorithm: ").append(sigAlgorithm).append('\n');
        for (byte[] c : certChainDer) {
            sb.append("Cert: ").append(b64.encodeToString(c)).append('\n');
        }
        sb.append("Signature: ").append(b64.encodeToString(signature)).append('\n');
        if (timestamp != null) {
            sb.append("Timestamp: ").append(b64.encodeToString(timestamp)).append('\n');
        }
        sb.append(END).append('\n');
        return sb.toString();
    }

    static SignatureFile read(Path path) throws IOException {
        if (!Files.isRegularFile(path)) {
            throw new IOException("Signature file is not a regular file");
        }
        byte[] raw;
        try (InputStream in = Files.newInputStream(path)) {
            raw = in.readNBytes(MAX_SIG_FILE_BYTES + 1);
        }
        if (raw.length > MAX_SIG_FILE_BYTES) {
            throw new IOException("Signature file too large");
        }
        return parse(new String(raw, StandardCharsets.UTF_8));
    }

    static SignatureFile parse(String text) throws IOException {
        String[] lines = text.replace("\r\n", "\n").split("\n", -1);
        int n = lines.length;
        // trailing empty line is allowed (final newline)
        if (n > 0 && lines[n - 1].isEmpty()) n--;
        if (n < 3 || !BEGIN.equals(lines[0]) || !END.equals(lines[n - 1])) {
            throw new IOException("Malformed signature file (markers)");
        }

        Set<String> seen = new HashSet<>();
        List<byte[]> certs = new ArrayList<>();
        byte[] digest = null;
        byte[] signature = null;
        byte[] timestamp = null;
        Long size = null;
        Instant signedAt = null;
        String algorithm = null;

        try {
            for (int i = 1; i < n - 1; i++) {
                String line = lines[i];
                int sep = line.indexOf(": ");
                if (sep <= 0) throw new IOException("Malformed line " + (i + 1));
                String key = line.substring(0, sep);
                String value = line.substring(sep + 2);

                if (!key.equals("Cert") && !seen.add(key)) {
                    throw new IOException("Duplicate field: " + key);
                }
                switch (key) {
                    case "Version" -> {
                        if (!"1".equals(value)) throw new IOException("Unsupported version");
                    }
                    case "Hash" -> {
                        if (!KeyPolicy.FILE_HASH.equals(value)) throw new IOException("Unsupported hash");
                    }
                    case "Digest" -> digest = Base64.getDecoder().decode(value);
                    case "Size" -> {
                        if (!value.matches("[0-9]{1,18}")) throw new IOException("Invalid size");
                        size = Long.parseLong(value);
                    }
                    case "Signed-At" -> {
                        signedAt = Instant.parse(value);
                        if (!signedAt.toString().equals(value)) throw new IOException("Non-canonical date");
                    }
                    case "Algorithm" -> algorithm = value;
                    case "Cert" -> {
                        if (certs.size() >= MAX_CERTS) throw new IOException("Too many certificates");
                        byte[] der = Base64.getDecoder().decode(value);
                        if (der.length == 0 || der.length > MAX_CERT_BYTES) throw new IOException("Invalid certificate size");
                        certs.add(der);
                    }
                    case "Signature" -> {
                        signature = Base64.getDecoder().decode(value);
                        if (signature.length == 0 || signature.length > MAX_SIGNATURE_BYTES) {
                            throw new IOException("Invalid signature size");
                        }
                    }
                    case "Timestamp" -> {
                        timestamp = Base64.getDecoder().decode(value);
                        if (timestamp.length == 0 || timestamp.length > MAX_TIMESTAMP_BYTES) {
                            throw new IOException("Invalid timestamp size");
                        }
                    }
                    default -> throw new IOException("Unknown field: " + key);
                }
            }
        } catch (IllegalArgumentException | java.time.DateTimeException e) {
            throw new IOException("Malformed signature file (encoding)");
        }

        if (digest == null || digest.length != KeyPolicy.FILE_HASH_LEN || size == null
                || signedAt == null || algorithm == null || certs.isEmpty() || signature == null
                || !seen.containsAll(Set.of("Version", "Hash"))) {
            throw new IOException("Incomplete signature file");
        }
        return new SignatureFile(digest, size, signedAt, algorithm, List.copyOf(certs), signature, timestamp);
    }
}
