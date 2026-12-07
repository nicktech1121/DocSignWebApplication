
package com.docsign.web.persistence;

import com.docsign.web.domain.Role;
import com.docsign.web.domain.UserAccount;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "app_user")
public class UserEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 64)
    private String username;

    @Column(nullable = false, length = 100)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Role role;

    @Column(nullable = false)
    private boolean enabled;

    @Column(nullable = false)
    private boolean mustChangePassword;

    @Column(length = 400)
    private String totpSecretEnc;

    @Column(nullable = false)
    private boolean totpEnabled;

    @Column(nullable = false)
    private long lastTotpStep;

    @Column(name = "org_code", length = 64)
    private String orgCode;

    @Column(name = "org_name", length = 120)
    private String orgName;

    @Column(name = "super_admin", nullable = false)
    private boolean superAdmin;

    private Instant createdAt;
    private Instant tempPasswordExpiresAt;

    protected UserEntity() {} // required by JPA

    public static UserEntity empty() {
        return new UserEntity();
    }

    public Long getId() { return id; }

    public void copyFrom(UserAccount u) {
        username = u.getUsername();
        passwordHash = u.getPasswordHash();
        role = u.getRole();
        enabled = u.isEnabled();
        mustChangePassword = u.isMustChangePassword();
        totpSecretEnc = u.getTotpSecretEnc();
        totpEnabled = u.isTotpEnabled();
        lastTotpStep = u.getLastTotpStep();
        createdAt = u.getCreatedAt();
        tempPasswordExpiresAt = u.getTempPasswordExpiresAt();
        orgCode = u.getOrgCode();
        orgName = u.getOrgName();
        superAdmin = u.isSuperAdmin();
    }

    public UserAccount toDomain() {
        UserAccount u = new UserAccount();
        u.setId(id);
        u.setUsername(username);
        u.setPasswordHash(passwordHash);
        u.setRole(role);
        u.setEnabled(enabled);
        u.setMustChangePassword(mustChangePassword);
        u.setTotpSecretEnc(totpSecretEnc);
        u.setTotpEnabled(totpEnabled);
        u.setLastTotpStep(lastTotpStep);
        u.setCreatedAt(createdAt);
        u.setTempPasswordExpiresAt(tempPasswordExpiresAt);
        u.setOrgCode(orgCode);
        u.setOrgName(orgName);
        u.setSuperAdmin(superAdmin);
        return u;
    }
}