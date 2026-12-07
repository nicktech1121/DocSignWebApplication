
package com.docsign.web.domain;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;

/** Administration of the accounts (only an active administrator may call these methods). */
public final class UserAdminService {

    public static final class RuleException extends Exception {
        private static final long serialVersionUID = 1L;
        public RuleException(String message) { super(message); }
    }

    public record Created(String username, String temporaryPassword, String orgCode, String orgName) {
        public Created(String username, String temporaryPassword) {
            this(username, temporaryPassword, null, null);
        }
    }

    private static final Pattern USERNAME = Pattern.compile("[a-z0-9._-]{3,32}");
    private static final String DEFAULT_BOOTSTRAP_ORG = "ORG-DEFAULT";
    private static final String DEFAULT_BOOTSTRAP_ORG_NAME = "Organisation principale";
    private static final String ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
    private static final Duration TEMP_VALIDITY = Duration.ofHours(24);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final UserDirectory users;
    private final PasswordHasher hasher;
    private final Clock clock;

    public UserAdminService(UserDirectory users, PasswordHasher hasher, Clock clock) {
        this.users = users;
        this.hasher = hasher;
        this.clock = clock;
    }

    /** First start only: creates the first super administrator from a password given through the environment. */
    public boolean bootstrapAdmin(String username, String password) throws RuleException {
        if (users.count() > 0 || password == null || password.isBlank()) return false;
        String problem = PasswordPolicy.problem(password, username);
        if (problem != null) throw new RuleException("Mot de passe administrateur initial refusé : " + problem);
        UserAccount a = newAccount(
                username.toLowerCase(Locale.ROOT),
                Role.ADMIN,
                DEFAULT_BOOTSTRAP_ORG,
                DEFAULT_BOOTSTRAP_ORG_NAME,
                password
        );
        a.setSuperAdmin(true);
        users.save(a);
        return true;
    }

    public boolean isSuperAdmin(String actor) {
        if (actor == null) return false;
        UserAccount a = users.findByUsername(actor.trim().toLowerCase(Locale.ROOT)).orElse(null);
        return isSuperAdminAccount(a);
    }

    public Created create(String actor, String newUsername, Role role) throws RuleException {
        return create(actor, newUsername, role, null, null);
    }

    public Created create(String actor, String newUsername, Role role, String requestedOrgCode) throws RuleException {
        return create(actor, newUsername, role, requestedOrgCode, null);
    }

    public Created create(String actor, String newUsername, Role role, String requestedOrgCode, String requestedOrgName)
            throws RuleException {
        UserAccount admin = requireAdmin(actor);
        String name = newUsername == null ? "" : newUsername.trim().toLowerCase(Locale.ROOT);
        if (!USERNAME.matcher(name).matches()) {
            throw new RuleException("Identifiant invalide (3 à 32 caractères : lettres minuscules, chiffres, . _ -).");
        }
        if (users.findByUsername(name).isPresent()) {
            throw new RuleException("Cet identifiant existe déjà.");
        }

        boolean actorIsSuper = isSuperAdminAccount(admin);
        String targetOrgCode;
        String targetOrgName;

        if (actorIsSuper) {
            String cleanName = normalizeOrgName(requestedOrgName);
            String cleanCode = normalizeOrgCode(requestedOrgCode);

            if (cleanName != null) {
                if (cleanName.length() < 2 || cleanName.length() > 120) {
                    throw new RuleException("Le nom d'organisation doit contenir entre 2 et 120 caractères.");
                }
                // Reuse existing UUID if a user already exists with this exact organisation name
                String existingCode = findOrgCodeByName(cleanName);
                targetOrgCode = cleanCode != null ? cleanCode : (existingCode != null ? existingCode : UUID.randomUUID().toString());
                targetOrgName = cleanName;
            } else if (cleanCode != null) {
                targetOrgCode = cleanCode;
                String existingName = findOrgNameByCode(cleanCode);
                targetOrgName = existingName != null ? existingName : cleanCode;
            } else {
                targetOrgCode = normalizeOrgCode(admin.getOrgCode()) != null ? normalizeOrgCode(admin.getOrgCode()) : DEFAULT_BOOTSTRAP_ORG;
                targetOrgName = normalizeOrgName(admin.getOrgName()) != null ? normalizeOrgName(admin.getOrgName()) : DEFAULT_BOOTSTRAP_ORG_NAME;
            }
        } else {
            // Organisation admin always creates users inside their own organisation UUID & name
            targetOrgCode = normalizeOrgCode(admin.getOrgCode());
            if (targetOrgCode == null) {
                throw new RuleException("Organisation de l'administrateur introuvable.");
            }
            String cleanRequestedCode = normalizeOrgCode(requestedOrgCode);
            if (cleanRequestedCode != null && !cleanRequestedCode.equalsIgnoreCase(targetOrgCode)) {
                throw new RuleException("Accès refusé : seul le super administrateur peut créer un compte pour une autre organisation.");
            }
            String existingName = findOrgNameByCode(targetOrgCode);
            targetOrgName = normalizeOrgName(admin.getOrgName()) != null
                    ? normalizeOrgName(admin.getOrgName())
                    : (existingName != null ? existingName : targetOrgCode);
        }

        Role assignedRole = role == null ? Role.SIGNER : role;
        String temp = randomPassword();
        users.save(newAccount(name, assignedRole, targetOrgCode, targetOrgName, temp));
        return new Created(name, temp, targetOrgCode, targetOrgName);
    }

    public Created resetAccess(String actor, String username) throws RuleException {
        UserAccount admin = requireAdmin(actor);
        UserAccount u = requireTargetInScope(admin, username);
        String temp = randomPassword();
        Instant now = clock.instant();
        u.setPasswordHash(hasher.hash(temp));
        u.setMustChangePassword(true);
        u.setTempPasswordExpiresAt(now.plus(TEMP_VALIDITY));
        u.setTotpEnabled(false);
        u.setTotpSecretEnc(null);
        u.setLastTotpStep(-1);
        users.save(u);
        return new Created(u.getUsername(), temp, u.getOrgCode(), u.getOrgName());
    }

    public void setEnabled(String actor, String username, boolean enabled) throws RuleException {
        UserAccount admin = requireAdmin(actor);
        UserAccount u = requireTargetInScope(admin, username);
        if (!enabled) {
            if (u.getUsername().equalsIgnoreCase(actor)) {
                throw new RuleException("Vous ne pouvez pas désactiver votre propre compte.");
            }
            if (u.getRole() == Role.ADMIN && u.isEnabled() && users.countActiveAdmins() <= 1) {
                throw new RuleException("Impossible : ce serait le dernier administrateur actif.");
            }
        }
        u.setEnabled(enabled);
        users.save(u);
    }

    public List<UserAccount> list(String actor) throws RuleException {
        UserAccount admin = requireAdmin(actor);
        boolean actorIsSuper = isSuperAdminAccount(admin);
        String adminOrg = normalizeOrgCode(admin.getOrgCode());
        return users.findAll().stream()
                .filter(u -> actorIsSuper || (adminOrg != null && adminOrg.equalsIgnoreCase(normalizeOrgCode(u.getOrgCode()))))
                .sorted(Comparator.comparing(UserAccount::getUsername))
                .toList();
    }

    private UserAccount requireAdmin(String actor) throws RuleException {
        UserAccount a = actor == null ? null : users.findByUsername(actor.trim().toLowerCase(Locale.ROOT)).orElse(null);
        if (a == null || !a.isEnabled() || a.getRole() != Role.ADMIN) {
            throw new RuleException("Action réservée aux administrateurs.");
        }
        return a;
    }

    private UserAccount requireTargetInScope(UserAccount admin, String username) throws RuleException {
        String cleanTarget = username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
        UserAccount target = users.findByUsername(cleanTarget).orElseThrow(() -> new RuleException("Compte introuvable."));
        if (isSuperAdminAccount(admin)) {
            return target;
        }
        String adminOrg = normalizeOrgCode(admin.getOrgCode());
        String targetOrg = normalizeOrgCode(target.getOrgCode());
        if (adminOrg == null || !adminOrg.equalsIgnoreCase(targetOrg)) {
            throw new RuleException("Accès refusé : ce compte appartient à une autre organisation.");
        }
        return target;
    }

    private boolean isSuperAdminAccount(UserAccount u) {
        if (u == null || !u.isEnabled() || u.getRole() != Role.ADMIN) return false;
        if (u.isSuperAdmin()) return true;
        return DEFAULT_BOOTSTRAP_ORG.equalsIgnoreCase(normalizeOrgCode(u.getOrgCode()));
    }

    private String findOrgCodeByName(String orgName) {
        return users.findAll().stream()
                .filter(u -> normalizeOrgName(u.getOrgName()) != null
                        && normalizeOrgName(u.getOrgName()).equalsIgnoreCase(orgName))
                .map(u -> normalizeOrgCode(u.getOrgCode()))
                .filter(c -> c != null)
                .findFirst()
                .orElse(null);
    }

    private String findOrgNameByCode(String orgCode) {
        return users.findAll().stream()
                .filter(u -> normalizeOrgCode(u.getOrgCode()) != null
                        && normalizeOrgCode(u.getOrgCode()).equalsIgnoreCase(orgCode))
                .map(u -> normalizeOrgName(u.getOrgName()))
                .filter(n -> n != null)
                .findFirst()
                .orElse(null);
    }

    private UserAccount newAccount(String username, Role role, String orgCode, String orgName, String tempPassword) {
        Instant now = clock.instant();
        UserAccount u = new UserAccount();
        u.setUsername(username);
        u.setRole(role);
        u.setOrgCode(orgCode);
        u.setOrgName(orgName);
        u.setPasswordHash(hasher.hash(tempPassword));
        u.setMustChangePassword(true);
        u.setTempPasswordExpiresAt(now.plus(TEMP_VALIDITY));
        u.setCreatedAt(now);
        return u;
    }

    private static String randomPassword() {
        StringBuilder sb = new StringBuilder(16);
        for (int i = 0; i < 16; i++) sb.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
        return sb.toString();
    }

    private static String normalizeOrgCode(String orgCode) {
        if (orgCode == null || orgCode.isBlank()) {
            return null;
        }
        return orgCode.trim();
    }

    private static String normalizeOrgName(String orgName) {
        if (orgName == null || orgName.isBlank()) {
            return null;
        }
        return orgName.trim();
    }
}