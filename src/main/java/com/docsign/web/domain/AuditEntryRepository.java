
package com.docsign.web.domain;

import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditEntryRepository extends JpaRepository<AuditEntry, Long> {

    List<AuditEntry> findByOrgCodeOrderByOccurredAtUtcDesc(String orgCode);

    List<AuditEntry> findByOrgCodeAndRefOrderByOccurredAtUtcDesc(String orgCode, String ref);
}