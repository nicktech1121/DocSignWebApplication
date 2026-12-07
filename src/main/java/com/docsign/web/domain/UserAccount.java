
package com.docsign.web.domain;

import java.time.Instant;

/** A member of the organisation allowed to sign. Plain object; persisted by an adapter. */
public final class UserAccount {
    private Long id;
    private String username;
    private String passwordHash;
    private Role role = Role.SIGNER;
    private boolean enabled = true;
    private boolean mustChangePassword = true;
    private String totpSecretEnc;          // AES-GCM encrypted
    private boolean totpEnabled;
    private long lastTotpStep = -1;        // replay protection
    private Instant createdAt;
    private Instant tempPasswordExpiresAt; // set while the password is a temporary one
    private String orgCode;                // technical immutable ID (UUID or default org code)
    private String orgName;                // human-readable organisation name (e.g. TechSoft sarl)
    private boolean superAdmin;            // platform-level super administrator

    public String getOrgCode() {
        return orgCode;
    }

    public void setOrgCode(String orgCode) {
        this.orgCode = orgCode != null && !orgCode.isBlank() ? orgCode.trim() : null;
    }

    public String getOrgName() {
        return orgName;
    }

    public void setOrgName(String orgName) {
        this.orgName = orgName != null && !orgName.isBlank() ? orgName.trim() : null;
    }

    public boolean isSuperAdmin() {
        return superAdmin;
    }

    public void setSuperAdmin(boolean superAdmin) {
        this.superAdmin = superAdmin;
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }
    public String getPasswordHash() { return passwordHash; }
    public void setPasswordHash(String passwordHash) { this.passwordHash = passwordHash; }
    public Role getRole() { return role; }
    public void setRole(Role role) { this.role = role; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isMustChangePassword() { return mustChangePassword; }
    public void setMustChangePassword(boolean v) { this.mustChangePassword = v; }
    public String getTotpSecretEnc() { return totpSecretEnc; }
    public void setTotpSecretEnc(String v) { this.totpSecretEnc = v; }
    public boolean isTotpEnabled() { return totpEnabled; }
    public void setTotpEnabled(boolean v) { this.totpEnabled = v; }
    public long getLastTotpStep() { return lastTotpStep; }
    public void setLastTotpStep(long v) { this.lastTotpStep = v; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant v) { this.createdAt = v; }
    public Instant getTempPasswordExpiresAt() { return tempPasswordExpiresAt; }
    public void setTempPasswordExpiresAt(Instant v) { this.tempPasswordExpiresAt = v; }

    /** True while the account still has to change its password or enrol an authenticator app. */
    public boolean needsSetup() { return mustChangePassword || !totpEnabled; }
}