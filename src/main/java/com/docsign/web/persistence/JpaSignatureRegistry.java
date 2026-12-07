
package com.docsign.web.persistence;

import com.docsign.web.domain.SignatureRegistry;
import com.docsign.web.domain.SignedDocument;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Component;

/** Adapter: the registry of signed documents, stored with Spring Data JPA. */
@Component
public class JpaSignatureRegistry implements SignatureRegistry {

    private static final int MAX_PAGE_SIZE = 500;

    private final SignatureRepository repo;

    public JpaSignatureRegistry(SignatureRepository repo) {
        this.repo = Objects.requireNonNull(repo, "repo");
    }

    @Override
    public SignedDocument save(SignedDocument d) {
        Objects.requireNonNull(d, "signedDocument");
        SignatureEntity e = d.getId() == null
                ? SignatureEntity.empty()
                : repo.findById(d.getId()).orElseGet(SignatureEntity::empty);
        e.copyFrom(d);
        e = repo.save(e);
        d.setId(e.getId());
        return d;
    }

    @Override
    public Optional<SignedDocument> findByRef(String ref) {
        if (ref == null || ref.isBlank()) return Optional.empty();
        return repo.findByRef(ref.trim()).map(SignatureEntity::toDomain);
    }

    @Override
    public Optional<SignedDocument> findLatestBySha256(String sha256) {
        if (sha256 == null || sha256.isBlank()) return Optional.empty();
        return repo.findFirstBySha256OrderBySignedAtDesc(sha256.trim().toLowerCase()).map(SignatureEntity::toDomain);
    }

    @Override
    public List<SignedDocument> recent(int max) {
        int size = boundedSize(max);
        return repo.findAllByOrderBySignedAtDesc(PageRequest.of(0, size)).stream()
                .map(SignatureEntity::toDomain).toList();
    }

    public List<SignedDocument> recentByOrg(String orgCode, int max) {
        if (orgCode == null || orgCode.isBlank()) return List.of();
        int size = boundedSize(max);
        return repo.findByOrgCodeOrderBySignedAtDesc(orgCode.trim().toUpperCase(), PageRequest.of(0, size)).stream()
                .map(SignatureEntity::toDomain).toList();
    }

    @Override
    public List<SignedDocument> recentBy(String username, int max) {
        if (username == null || username.isBlank()) return List.of();
        int size = boundedSize(max);
        return repo.findBySignedByOrderBySignedAtDesc(username.trim(), PageRequest.of(0, size)).stream()
                .map(SignatureEntity::toDomain).toList();
    }

    private static int boundedSize(int max) {
        if (max <= 0) return 1;
        return Math.min(max, MAX_PAGE_SIZE);
    }
}