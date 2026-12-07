
package com.docsign.web.persistence;

import com.docsign.web.domain.DocKind;
import com.docsign.web.domain.SignedDocument;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(
    name = "signed_document",
    indexes = {
        @Index(name = "idx_signed_document_sha256", columnList = "sha256"),
        @Index(name = "idx_signed_document_org_code", columnList = "org_code")
    }
)
public class SignatureEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "org_code", length = 64)
    private String orgCode;

    @Column(name = "org_name", length = 160)
    private String orgName;

    @Column(nullable = false, unique = true, length = 16)
    private String ref;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private DocKind kind;

    @Column(nullable = false, length = 64)
    private String sha256;

    @Column(length = 255)
    private String fileName;

    @Column(nullable = false, length = 64)
    private String signedBy;

    @Column(nullable = false)
    private Instant signedAt;

    @Column(nullable = false)
    private boolean revoked;

    private Instant revokedAt;

    @Column(length = 64)
    private String revokedBy;

    @Column(length = 255)
    private String revokeReason;

    protected SignatureEntity() {} // required by JPA

    public static SignatureEntity empty() {
        return new SignatureEntity();
    }

    public Long getId() { return id; }

    public void copyFrom(SignedDocument d) {
        orgCode = d.getOrgCode();
        orgName = d.getOrgName();
        ref = d.getRef();
        kind = d.getKind();
        sha256 = d.getSha256();
        fileName = d.getFileName();
        signedBy = d.getSignedBy();
        signedAt = d.getSignedAt();
        revoked = d.isRevoked();
        revokedAt = d.getRevokedAt();
        revokedBy = d.getRevokedBy();
        revokeReason = d.getRevokeReason();
    }

    public SignedDocument toDomain() {
        SignedDocument d = new SignedDocument();
        d.setId(id);
        d.setOrgCode(orgCode);
        d.setOrgName(orgName);
        d.setRef(ref);
        d.setKind(kind);
        d.setSha256(sha256);
        d.setFileName(fileName);
        d.setSignedBy(signedBy);
        d.setSignedAt(signedAt);
        d.setRevoked(revoked);
        d.setRevokedAt(revokedAt);
        d.setRevokedBy(revokedBy);
        d.setRevokeReason(revokeReason);
        return d;
    }
}