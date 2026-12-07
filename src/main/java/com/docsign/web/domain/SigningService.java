
package com.docsign.web.domain;

import com.docsign.DocSignCore;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;

/** Signs documents with the organisation's key and records each signature in the registry. */
public final class SigningService {

    public static final class SigningException extends Exception {
        private static final long serialVersionUID = 1L;
        public SigningException(String message) { super(message); }
        public SigningException(String message, Throwable cause) { super(message, cause); }
    }

    /** What the employee receives. */
    public record Output(byte[] content, String suggestedFileName, String contentType, SignedDocument entry) {}

    private static final SecureRandom RANDOM = new SecureRandom();

    private final Path keystore;
    private final char[] keystorePassword;
    private final String alias;
    private final SignatureRegistry registry;
    private final RevocationService revocationService;
    private final UserDirectory users;
    private final OrganisationRepository organisations;
    private final AuditService auditService;
    private final Clock clock;
    private final long maxBytes;

    public SigningService(Path keystore, char[] keystorePassword, String alias, SignatureRegistry registry,
                          Clock clock, long maxBytes) {
        this(keystore, keystorePassword, alias, registry, null, null, null, null, clock, maxBytes);
    }

    public SigningService(Path keystore, char[] keystorePassword, String alias, SignatureRegistry registry,
                          RevocationService revocationService, Clock clock, long maxBytes) {
        this(keystore, keystorePassword, alias, registry, revocationService, null, null, null, clock, maxBytes);
    }

    public SigningService(Path keystore, char[] keystorePassword, String alias, SignatureRegistry registry,
                          RevocationService revocationService, UserDirectory users,
                          OrganisationRepository organisations, AuditService auditService,
                          Clock clock, long maxBytes) {
        this.keystore = Objects.requireNonNull(keystore, "keystore");
        this.keystorePassword = Objects.requireNonNull(keystorePassword, "keystorePassword").clone();
        this.alias = alias;
        this.registry = Objects.requireNonNull(registry, "registry");
        this.revocationService = revocationService;
        this.users = users;
        this.organisations = organisations;
        this.auditService = auditService;
        this.clock = Objects.requireNonNull(clock, "clock").withZone(ZoneOffset.UTC);
        this.maxBytes = maxBytes;
    }

    /**
     * PDF files get an integrated signature; any other file gets a detached .sig.
     *
     * @param username the authenticated employee who triggered the signature
     */
    public Output sign(byte[] data, String originalFileName, String username) throws SigningException {
        if (username == null || username.isBlank()) {
            throw new SigningException("Identifiant du signataire manquant.");
        }
        if (data == null || data.length == 0) {
            throw new SigningException("Le fichier est vide.");
        }
        if (data.length > maxBytes) {
            throw new SigningException("Le fichier dépasse la taille maximale autorisée (" + (maxBytes / 1_000_000) + " Mo).");
        }
        if (revocationService != null && alias != null && !alias.isBlank() && revocationService.isRevoked(alias)) {
            throw new SigningException("La clé ou le certificat de signature a été révoqué.");
        }

        String actor = username.trim();
        String orgCode = null;
        String orgName = null;
        if (users != null) {
            UserAccount user = users.findByUsername(actor).orElse(null);
            if (user != null && user.getOrgCode() != null && !user.getOrgCode().isBlank()) {
                orgCode = user.getOrgCode().trim();
                if (user.getOrgName() != null && !user.getOrgName().isBlank()) {
                    orgName = user.getOrgName().trim();
                } else if (organisations != null) {
                    final String lookupCode = orgCode;
                    orgName = organisations.findByOrgCode(lookupCode)
                            .or(() -> organisations.findByOrgCode(lookupCode.toUpperCase(Locale.ROOT)))
                            .map(Organisation::getOrgName)
                            .filter(n -> n != null && !n.isBlank())
                            .orElse(lookupCode);
                } else {
                    orgName = orgCode;
                }
            }
        }

        String name = safeName(originalFileName);
        boolean pdf = DocSignCore.looksLikePdf(data);
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);

        SignedDocument entry = new SignedDocument();
        entry.setOrgCode(orgCode);
        entry.setOrgName(orgName);
        entry.setSignedAt(now);
        entry.setSignedBy(actor);
        entry.setFileName(name);

        char[] passwordCopy = keystorePassword.clone();
        try {
            byte[] out;
            String outName;
            String type;
            String action;
            if (pdf) {
                out = DocSignCore.signPdf(keystore, passwordCopy, alias, data, now);
                outName = stripExtension(name, ".pdf") + "-signe.pdf";
                type = "application/pdf";
                action = "SIGN_PDF";
                entry.setKind(DocKind.PDF);
                entry.setSha256(DocSignCore.sha256Hex(out));
            } else {
                out = DocSignCore.signDetached(keystore, passwordCopy, alias, data);
                outName = name + ".sig";
                type = "application/octet-stream";
                action = "SIGN_DETACHED";
                entry.setKind(DocKind.DETACHED);
                entry.setSha256(DocSignCore.sha256Hex(data));
            }
            entry.setRef(newRef());
            SignedDocument saved = registry.save(entry);

            final String auditOrgCode = orgCode;
            if (auditService != null && auditOrgCode != null) {
                auditService.record(auditOrgCode, actor, action, saved.getRef(), saved.getSha256(), name);
            }

            return new Output(out, outName, type, saved);
        } catch (IOException | GeneralSecurityException e) {
            throw new SigningException("La signature a échoué (fichier non pris en charge, PDF protégé ou erreur de clé).", e);
        } finally {
            Arrays.fill(passwordCopy, '\0');
        }
    }

    private String newRef() {
        for (int i = 0; i < 20; i++) {
            byte[] r = new byte[7];
            RANDOM.nextBytes(r);
            String ref = Base32.encode(r).substring(0, 10);
            if (registry.findByRef(ref).isEmpty()) return ref;
        }
        throw new IllegalStateException("Cannot generate a unique reference");
    }

    /** Last path segment only, without control or risky characters. */
    static String safeName(String original) {
        String n = original == null ? "" : original;
        n = n.substring(Math.max(n.lastIndexOf('/'), n.lastIndexOf('\\')) + 1);
        StringBuilder sb = new StringBuilder();
        for (char c : n.toCharArray()) {
            if (c < 0x20 || c == 0x7f || "\"<>:|?*".indexOf(c) >= 0) continue;
            sb.append(c);
        }
        String s = sb.toString().trim();
        if (s.length() > 120) s = s.substring(0, 120);
        return s.isEmpty() || s.equals(".") || s.equals("..") ? "document" : s;
    }

    private static String stripExtension(String name, String ext) {
        return name.toLowerCase(Locale.ROOT).endsWith(ext) ? name.substring(0, name.length() - ext.length()) : name;
    }
}