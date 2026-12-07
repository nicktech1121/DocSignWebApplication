package com.docsign;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;

/** Streaming hash of a file (constant memory, works for very large files). */
record FileDigest(byte[] digest, long size) {

    /** Hash of data already held in memory (used by the web application: nothing is written to disk). */
    static FileDigest of(byte[] data) throws GeneralSecurityException {
        return new FileDigest(MessageDigest.getInstance(KeyPolicy.FILE_HASH).digest(data), data.length);
    }

    static FileDigest of(Path file) throws IOException, GeneralSecurityException {
        if (!Files.isRegularFile(file)) {
            throw new IOException("Not a regular file: " + Text.safe(file.toString()));
        }
        MessageDigest md = MessageDigest.getInstance(KeyPolicy.FILE_HASH);
        long total = 0;
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buf = new byte[64 * 1024];
            int r;
            while ((r = in.read(buf)) != -1) {
                md.update(buf, 0, r);
                total += r;
            }
        }
        return new FileDigest(md.digest(), total);
    }
}
