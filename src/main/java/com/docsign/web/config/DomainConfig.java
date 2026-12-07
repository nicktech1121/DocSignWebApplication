
package com.docsign.web.config;

import com.docsign.DocSignCore;
import com.docsign.web.domain.AccountService;
import com.docsign.web.domain.AuditService;
import com.docsign.web.domain.AuthService;
import com.docsign.web.domain.LoginGuard;
import com.docsign.web.domain.OrganisationRepository;
import com.docsign.web.domain.PasswordHasher;
import com.docsign.web.domain.RateLimiter;
import com.docsign.web.domain.RevocationService;
import com.docsign.web.domain.SecretCipher;
import com.docsign.web.domain.SignatureRegistry;
import com.docsign.web.domain.SigningService;
import com.docsign.web.domain.TotpService;
import com.docsign.web.domain.UserAdminService;
import com.docsign.web.domain.UserDirectory;
import com.docsign.web.domain.VerificationService;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

/** Wires the framework-free business classes (com.docsign.web.domain) as Spring beans. */
@Configuration(proxyBeanMethods = false)
public class DomainConfig {

    private static final Logger log = LoggerFactory.getLogger(DomainConfig.class);

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    TotpService totpService() {
        return new TotpService();
    }

    @Bean
    SecretCipher secretCipher(DocSignProperties p, Environment env) {
        if (!p.getDataKey().isBlank()) return SecretCipher.fromBase64(p.getDataKey());
        if (env.acceptsProfiles(Profiles.of("prod"))) {
            throw new IllegalStateException("DOCSIGN_DATA_KEY is required in production (32 random bytes, Base64).");
        }
        log.warn("No docsign.data-key: using a temporary key (authenticator secrets will not survive a restart). Development only.");
        return SecretCipher.fromBase64(SecretCipher.newBase64Key());
    }

    /** BCrypt on a SHA-256 pre-hash: no 72-byte password limit, and no truncation surprises. */
    @Bean
    PasswordHasher passwordHasher() {
        BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder(12);
        return new PasswordHasher() {
            @Override
            public String hash(String raw) {
                return bcrypt.encode(prehash(raw));
            }

            @Override
            public boolean matches(String raw, String hash) {
                return hash != null && bcrypt.matches(prehash(raw), hash);
            }

            private String prehash(String raw) {
                try {
                    return Base64.getEncoder().encodeToString(
                            MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8)));
                } catch (java.security.GeneralSecurityException e) {
                    throw new IllegalStateException(e);
                }
            }
        };
    }

    @Bean
    LoginGuard loginGuard(DocSignProperties p) {
        return new LoginGuard(p.getMaxLoginFailures(), Duration.ofMinutes(p.getLockMinutes()));
    }

    @Bean
    RateLimiter verifyRateLimiter(DocSignProperties p) {
        return new RateLimiter(p.getVerifyPerMinute(), Duration.ofMinutes(1));
    }

    /** Opens the keystore at startup: the application refuses to start with a missing, weak or expired key. */
    @Bean
    DocSignCore.OrgIdentity orgIdentity(DocSignProperties p, Clock clock) throws Exception {
        Path ks = p.getKeystorePath();
        if (ks == null || !Files.isRegularFile(ks)) {
            throw new IllegalStateException("Organisation key not found: set DOCSIGN_KEYSTORE_PATH (see README, step 'Créer la clé de l'organisation').");
        }
        if (p.getKeystorePassword().isBlank()) {
            throw new IllegalStateException("Set DOCSIGN_KEYSTORE_PASSWORD.");
        }
        char[] pw = p.getKeystorePassword().toCharArray();
        try {
            DocSignCore.OrgIdentity id = DocSignCore.loadIdentity(ks, pw, p.getKeystoreAlias());
            Instant end = id.leaf().getNotAfter().toInstant();
            long days = ChronoUnit.DAYS.between(clock.instant(), end);
            log.info("Organisation certificate: {} (SHA-256 {}), valid until {} ({} days left)",
                    id.commonName(), id.sha256Fingerprint(), end, days);
            if (days < 60) log.warn("The organisation certificate expires in {} days: plan its renewal.", days);
            return id;
        } finally {
            Arrays.fill(pw, '\0');
        }
    }

    @Bean
    SigningService signingService(DocSignProperties p, DocSignCore.OrgIdentity identity,
                                  SignatureRegistry registry, RevocationService revocationService,
                                  UserDirectory users, OrganisationRepository organisations,
                                  AuditService auditService, Clock clock) {
        char[] pw = p.getKeystorePassword().toCharArray();
        try {
            String alias = p.getKeystoreAlias().isBlank() ? null : p.getKeystoreAlias().trim();
            return new SigningService(p.getKeystorePath(), pw, alias, registry, revocationService,
                    users, organisations, auditService, clock, p.getMaxUploadMb() * 1_000_000L);
        } finally {
            Arrays.fill(pw, '\0');
        }
    }

    @Bean
    VerificationService verificationService(DocSignProperties p, DocSignCore.OrgIdentity identity,
                                            SignatureRegistry registry, Clock clock) throws Exception {
        List<X509Certificate> anchors = new ArrayList<>();
        anchors.add(identity.leaf());
        for (Path extra : p.getExtraTrustedCertificates()) {
            anchors.addAll(DocSignCore.parseCertificates(Files.readAllBytes(extra)));
        }
        return new VerificationService(anchors, registry, clock);
    }

    @Bean
    AuthService authService(UserDirectory users, PasswordHasher hasher, TotpService totp, SecretCipher cipher, LoginGuard guard) {
        return new AuthService(users, hasher, totp, cipher, guard);
    }

    @Bean
    AccountService accountService(UserDirectory users, PasswordHasher hasher, TotpService totp, SecretCipher cipher) {
        return new AccountService(users, hasher, totp, cipher);
    }

    @Bean
    UserAdminService userAdminService(UserDirectory users, PasswordHasher hasher, Clock clock) {
        return new UserAdminService(users, hasher, clock);
    }

    @Bean
    RevocationService revocationService(SignatureRegistry registry, UserDirectory users,
                                      AuditService auditService, Clock clock) {
        return new RevocationService(registry, users, auditService, clock);
    }

    /** First start only: creates the first administrator from DOCSIGN_BOOTSTRAP_ADMIN_PASSWORD (24 h to log in). */
    @Bean
    ApplicationRunner bootstrapAdmin(UserAdminService admin, DocSignProperties p) {
        return args -> {
            if (admin.bootstrapAdmin(p.getBootstrapAdminUsername(), p.getBootstrapAdminPassword())) {
                log.warn("First administrator '{}' created. Log in within 24 hours, then remove DOCSIGN_BOOTSTRAP_ADMIN_PASSWORD.",
                        p.getBootstrapAdminUsername());
            }
        };
    }
}