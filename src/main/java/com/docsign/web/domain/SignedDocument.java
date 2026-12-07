

package com.docsign.web.domain;

import java.time.Instant;

/** One line of the registry / journal: a document that the organisation signed through the website. */
public final class SignedDocument {
    private Long id;
    private String orgCode;
    private String orgName;
    private String ref;
    private DocKind kind;
    private String sha256;        // hash of the file handed out (PDF) or of the original document (detached)
    private String fileName;
    private String signedBy;      // internal only, never shown to the public
    private Instant signedAt;
    private boolean revoked;
    private Instant revokedAt;
    private String revokedBy;
    private String revokeReason;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getOrgCode() { return orgCode; }
    public void setOrgCode(String orgCode) { this.orgCode = orgCode != null ? orgCode.trim().toUpperCase() : null; }
    public String getOrgName() { return orgName; }
    public void setOrgName(String orgName) { this.orgName = orgName; }
    public String getRef() { return ref; }
    public void setRef(String ref) { this.ref = ref; }
    public DocKind getKind() { return kind; }
    public void setKind(DocKind kind) { this.kind = kind; }
    public String getSha256() { return sha256; }
    public void setSha256(String sha256) { this.sha256 = sha256; }
    public String getFileName() { return fileName; }
    public void setFileName(String fileName) { this.fileName = fileName; }
    public String getSignedBy() { return signedBy; }
    public void setSignedBy(String signedBy) { this.signedBy = signedBy; }
    public Instant getSignedAt() { return signedAt; }
    public void setSignedAt(Instant signedAt) { this.signedAt = signedAt; }
    public boolean isRevoked() { return revoked; }
    public void setRevoked(boolean revoked) { this.revoked = revoked; }
    public Instant getRevokedAt() { return revokedAt; }
    public void setRevokedAt(Instant revokedAt) { this.revokedAt = revokedAt; }
    public String getRevokedBy() { return revokedBy; }
    public void setRevokedBy(String revokedBy) { this.revokedBy = revokedBy; }
    public String getRevokeReason() { return revokeReason; }
    public void setRevokeReason(String revokeReason) { this.revokeReason = revokeReason; }
}
