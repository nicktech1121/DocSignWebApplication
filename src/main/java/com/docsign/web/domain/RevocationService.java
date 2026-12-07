
package com.docsign.web.domain;

import java.time.Clock;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages revocation of signed documents and immediate blocking of compromised signing keys/aliases.
 */
public final class RevocationService {

    public static final class RuleException extends Exception {
        private static final long serialVersionUID = 1L;
        public RuleException(String message) { super(message); }
    }

    private final SignatureRegistry registry;
    private final UserDirectory users;
    private final AuditService auditService;
    private final Clock clock;
    private final Set<String> revokedKeys = ConcurrentHashMap.newKeySet();

    public RevocationService(SignatureRegistry registry, UserDirectory users, Clock clock) {
        this(registry, users, null, clock);
    }

    public RevocationService(SignatureRegistry registry, UserDirectory users, AuditService auditService, Clock clock) {
        this.registry = Objects.requireNonNull(registry, "registry");
        this.users = Objects.requireNonNull(users, "users");
        this.auditService = auditService;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** Revokes a previously issued document signature (e.g. signed in error). */
    public void revoke(String actor, String ref, String reason) throws RuleException {
        UserAccount admin = requireActiveAdmin(actor);
        String why = cleanReason(reason);
        SignedDocument d = registry.findByRef(ref).orElseThrow(() -> new RuleException("Référence introuvable."));

        String adminOrg = normalizeOrg(admin.getOrgCode());
        String docOrg = normalizeOrg(d.getOrgCode());
        if (adminOrg != null && docOrg != null && !adminOrg.equals(docOrg)) {
            throw new RuleException("Accès refusé : ce document appartient à une autre organisation.");
        }

        if (d.isRevoked()) {
            throw new RuleException("Ce document est déjà révoqué.");
        }
        d.setRevoked(true);
        d.setRevokedAt(clock.instant());
        d.setRevokedBy(admin.getUsername());
        d.setRevokeReason(why);
        registry.save(d);

        if (auditService != null && docOrg != null) {
            auditService.record(docOrg, admin.getUsername(), "REVOKE_DOC", d.getRef(), d.getSha256(), why);
        }
    }

    /** Immediately revokes a signing key/alias so it can no longer be used to create signatures. */
    public void revokeKey(String actor, String keyId, String reason) throws RuleException {
        UserAccount admin = requireActiveAdmin(actor);
        String why = cleanReason(reason);
        if (keyId == null || keyId.isBlank()) {
            throw new RuleException("Identifiant de clé manquant.");
        }
        String normalizedKey = keyId.trim();
        revokedKeys.add(normalizedKey);

        String adminOrg = normalizeOrg(admin.getOrgCode());
        if (auditService != null && adminOrg != null) {
            auditService.record(adminOrg, admin.getUsername(), "REVOKE_KEY", null, null, normalizedKey + " : " + why);
        }
    }

    /** Returns true if the given key/alias has been marked as revoked/compromised. */
    public boolean isRevoked(String keyId) {
        return keyId != null && revokedKeys.contains(keyId.trim());
    }

    private UserAccount requireActiveAdmin(String actor) throws RuleException {
        UserAccount a = actor == null ? null : users.findByUsername(actor).orElse(null);
        if (a == null || !a.isEnabled() || a.getRole() != Role.ADMIN) {
            throw new RuleException("Action réservée aux administrateurs.");
        }
        return a;
    }

    private static String normalizeOrg(String orgCode) {
        if (orgCode == null || orgCode.isBlank()) return null;
        return orgCode.trim().toUpperCase();
    }

    private static String cleanReason(String reason) throws RuleException {
        String why = reason == null ? "" : reason.trim();
        if (why.isEmpty()) {
            throw new RuleException("Indiquez la raison de la révocation.");
        }
        return why.length() > 200 ? why.substring(0, 200) : why;
    }
}