
package com.docsign.web.domain;

import java.time.Instant;
import java.util.Locale;
import java.util.Optional;

/**
 * Login decision: password + authenticator code, with brute-force protection and replay protection.
 * The Spring Security adapter only calls {@link #authenticate}; all the rules live here (and are unit tested).
 */
public final class AuthService {

    /** Deliberately vague: the caller must not learn which part failed. */
    public static final class AuthException extends Exception {
        private static final long serialVersionUID = 1L;
        public AuthException() { super("Identifiants invalides ou compte temporairement bloqué"); }
    }

    public record Principal(String username, Role role, boolean needsSetup) {}

    private final UserDirectory users;
    private final PasswordHasher hasher;
    private final TotpService totp;
    private final SecretCipher cipher;
    private final LoginGuard guard;
    private final String dummyHash;

    public AuthService(UserDirectory users, PasswordHasher hasher, TotpService totp, SecretCipher cipher, LoginGuard guard) {
        this.users = users;
        this.hasher = hasher;
        this.totp = totp;
        this.cipher = cipher;
        this.guard = guard;
        this.dummyHash = hasher.hash("dummy-password-for-timing-equalisation");
    }

    public Principal authenticate(String username, String password, String totpCode, String ip, Instant now)
            throws AuthException {
        if (username == null || password == null || username.length() > 64 || password.length() > 128) {
            throw new AuthException();
        }
        String name = username.trim().toLowerCase(Locale.ROOT);
        if (guard.isBlocked(name, ip, now)) throw new AuthException();

        Optional<UserAccount> found = users.findByUsername(name);
        UserAccount u = found.orElse(null);
        // Always run one hash computation, so that unknown accounts cost the same time as known ones
        boolean ok = hasher.matches(password, u != null ? u.getPasswordHash() : dummyHash) && u != null;

        if (ok && !u.isEnabled()) ok = false;
        if (ok && u.isMustChangePassword() && u.getTempPasswordExpiresAt() != null
                && u.getTempPasswordExpiresAt().isBefore(now)) {
            ok = false; // temporary password expired
        }
        if (ok && u.isTotpEnabled()) {
            try {
                String secret = cipher.decrypt(u.getTotpSecretEnc());
                long step = totp.verify(secret, totpCode, now.toEpochMilli());
                if (step < 0 || step <= u.getLastTotpStep()) {
                    ok = false; // wrong code, or a code that was already used
                } else {
                    u.setLastTotpStep(step);
                    users.save(u);
                }
            } catch (IllegalArgumentException ex) {
                ok = false;
            }
        }
        if (!ok) {
            guard.recordFailure(name, ip, now);
            throw new AuthException();
        }
        guard.recordSuccess(name, ip);
        return new Principal(u.getUsername(), u.getRole(), u.needsSetup());
    }
}