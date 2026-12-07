package com.docsign.web.domain;

import java.util.List;
import java.util.Optional;

/** Port: the registry of signed documents (journal). */
public interface SignatureRegistry {
    SignedDocument save(SignedDocument doc);
    Optional<SignedDocument> findByRef(String ref);
    Optional<SignedDocument> findLatestBySha256(String sha256);
    List<SignedDocument> recent(int max);
    List<SignedDocument> recentBy(String username, int max);
    List<SignedDocument> recentByOrg(String orgCode, int max);
}
