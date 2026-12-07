
package com.docsign.web.domain;

import java.time.Instant;
import java.util.Objects;

/** What a user can do with his own account: choose a password, enrol an authenticator app. */
public final class AccountService {

    public static final class RuleException extends Exception {
        private static final long serialVersionUID = 1L;
        public RuleException(String message) { super(message); }
    }

    private final UserDirectory users;
    private final PasswordHasher hasher;
    private final TotpService totp;
    private final SecretCipher cipher;

    public AccountService(UserDirectory users, PasswordHasher hasher, TotpService totp, SecretCipher cipher) {
        this.users = Objects.requireNonNull(users, "users");
        this.hasher = Objects.requireNonNull(hasher, "hasher");
        this.totp = Objects.requireNonNull(totp, "totp");
        this.cipher = Objects.requireNonNull(cipher, "cipher");
    }

    public UserAccount get(String username) throws RuleException {
        String cleanUser = username == null ? "" : username.trim();
        if (cleanUser.isEmpty()) throw new RuleException("Compte introuvable.");
        return users.findByUsername(cleanUser).orElseThrow(() -> new RuleException("Compte introuvable."));
    }

    public void changePassword(String username, String currentPassword, String newPassword) throws RuleException {
        if (newPassword == null || newPassword.isEmpty()) {
            throw new RuleException("Le nouveau mot de passe est obligatoire.");
        }
        UserAccount u = get(username);
        if (!hasher.matches(currentPassword == null ? "" : currentPassword, u.getPasswordHash())) {
            throw new RuleException("Le mot de passe actuel est incorrect.");
        }
        String problem = PasswordPolicy.problem(newPassword, u.getUsername());
        if (problem != null) throw new RuleException(problem);
        if (hasher.matches(newPassword, u.getPasswordHash())) {
            throw new RuleException("Le nouveau mot de passe doit être différent de l'ancien.");
        }
        u.setPasswordHash(hasher.hash(newPassword));
        u.setMustChangePassword(false);
        u.setTempPasswordExpiresAt(null);
        users.save(u);
    }

    /** Creates a secret to show as a QR code. Nothing is stored until the user proves that his app works. */
    public String beginTotpEnrolment() {
        return totp.generateSecret();
    }

    public String otpAuthUri(String issuer, String username, String secret) {
        return totp.otpAuthUri(issuer, username, secret);
    }

    public void confirmTotpEnrolment(String username, String pendingSecret, String code, Instant now) throws RuleException {
        if (pendingSecret == null || pendingSecret.isBlank()) {
            throw new RuleException("Secret d'authentification temporaire manquant.");
        }
        if (code == null || code.isBlank()) {
            throw new RuleException("Code de vérification requis.");
        }
        Instant effectiveNow = now != null ? now : Instant.now();
        UserAccount u = get(username);
        if (u.isTotpEnabled()) throw new RuleException("La double authentification est déjà activée.");
        long step = totp.verify(pendingSecret.trim(), code.trim(), effectiveNow.toEpochMilli());
        if (step < 0) throw new RuleException("Code incorrect. Vérifiez l'heure de votre téléphone et réessayez.");
        u.setTotpSecretEnc(cipher.encrypt(pendingSecret.trim()));
        u.setTotpEnabled(true);
        u.setLastTotpStep(step);
        users.save(u);
    }
}