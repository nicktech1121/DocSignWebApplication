
package com.docsign.web.persistence;

import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SignatureRepository extends JpaRepository<SignatureEntity, Long> {
    Optional<SignatureEntity> findByRef(String ref);
    Optional<SignatureEntity> findFirstBySha256OrderBySignedAtDesc(String sha256);
    List<SignatureEntity> findAllByOrderBySignedAtDesc(Pageable page);
    List<SignatureEntity> findBySignedByOrderBySignedAtDesc(String signedBy, Pageable page);
    List<SignatureEntity> findByOrgCodeOrderBySignedAtDesc(String orgCode, Pageable page);
}