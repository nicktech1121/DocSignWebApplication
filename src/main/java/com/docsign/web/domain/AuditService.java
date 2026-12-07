
package com.docsign.web.domain;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

    private final AuditEntryRepository repository;
    private final Clock clock;

    public AuditService(AuditEntryRepository repository, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Transactional
    public void record(String orgCode, String actor, String action, String ref, String sha256, String details) {
        AuditEntry entry = new AuditEntry(
            orgCode,
            actor,
            action,
            ref,
            sha256,
            Instant.now(clock),
            details
        );
        repository.save(entry);
    }

    @Transactional(readOnly = true)
    public List<AuditEntry> findByOrganisation(String orgCode) {
        return repository.findByOrgCodeOrderByOccurredAtUtcDesc(
            Objects.requireNonNull(orgCode, "orgCode").trim().toUpperCase()
        );
    }

    @Transactional(readOnly = true)
    public List<AuditEntry> findByOrganisationAndRef(String orgCode, String ref) {
        return repository.findByOrgCodeAndRefOrderByOccurredAtUtcDesc(
            Objects.requireNonNull(orgCode, "orgCode").trim().toUpperCase(),
            Objects.requireNonNull(ref, "ref").trim().toUpperCase()
        );
    }
}