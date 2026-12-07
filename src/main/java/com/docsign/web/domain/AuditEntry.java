
package com.docsign.web.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Objects;

@Entity
@Table(
    name = "audit_journal",
    indexes = {
        @Index(name = "idx_audit_org_time", columnList = "org_code, occurred_at_utc"),
        @Index(name = "idx_audit_ref", columnList = "ref")
    }
)
public class AuditEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "org_code", nullable = false, length = 32, updatable = false)
    private String orgCode;

    @Column(nullable = false, length = 120, updatable = false)
    private String actor;

    @Column(nullable = false, length = 50, updatable = false)
    private String action;

    @Column(length = 32, updatable = false)
    private String ref;

    @Column(length = 64, updatable = false)
    private String sha256;

    @Column(name = "occurred_at_utc", nullable = false, updatable = false)
    private Instant occurredAtUtc;

    @Column(length = 255, updatable = false)
    private String details;

    protected AuditEntry() {
    }

    public AuditEntry(
        String orgCode,
        String actor,
        String action,
        String ref,
        String sha256,
        Instant occurredAtUtc,
        String details
    ) {
        this.orgCode = Objects.requireNonNull(orgCode, "orgCode").trim().toUpperCase();
        this.actor = Objects.requireNonNull(actor, "actor").trim();
        this.action = Objects.requireNonNull(action, "action").trim().toUpperCase();
        this.ref = ref;
        this.sha256 = sha256;
        this.occurredAtUtc = Objects.requireNonNull(occurredAtUtc, "occurredAtUtc");
        this.details = details;
    }

    public Long getId() {
        return id;
    }

    public String getOrgCode() {
        return orgCode;
    }

    public String getActor() {
        return actor;
    }

    public String getAction() {
        return action;
    }

    public String getRef() {
        return ref;
    }

    public String getSha256() {
        return sha256;
    }

    public Instant getOccurredAtUtc() {
        return occurredAtUtc;
    }

    public String getDetails() {
        return details;
    }
}