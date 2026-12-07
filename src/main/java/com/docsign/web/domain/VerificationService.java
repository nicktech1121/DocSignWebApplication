
package com.docsign.web.domain;

import com.docsign.DocSignCore;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * Public verification: is this document really from the organisation, and is it intact?
 * Two independent checks are combined: the cryptographic signature (against the organisation's certificate only)
 * and the registry of documents signed through the website.
 */
public final class VerificationService {

    public enum Status {
        /** valid signature of the organisation, document present in the registry and not revoked */
        AUTHENTIC,
        /** valid signature of the organisation, but the document is not in the registry */
        AUTHENTIC_NOT_REGISTERED,
        /** the organisation has revoked this document */
        REVOKED,
        /** the document was changed after it was signed */
        MODIFIED,
        /** signed, but not by the organisation */
        NOT_FROM_ORGANISATION,
        /** no valid signature */
        INVALID
    }

    public record Outcome(Status status, String message, String signerName, String certificateFingerprint,
                          Instant claimedTime, String sha256, SignedDocument registryEntry) {}

    /** What anybody may know about a registry entry (no employee, no file name). */
    public record PublicRecord(String ref, String orgCode, String orgName, DocKind kind,
                               Instant signedAt, boolean revoked, Instant revokedAt) {}

    private final List<X509Certificate> anchors;
    private final SignatureRegistry registry;
    private final Clock clock;

    public VerificationService(List<X509Certificate> organisationCertificates, SignatureRegistry registry, Clock clock) {
        this.anchors = List.copyOf(Objects.requireNonNull(organisationCertificates, "organisationCertificates"));
        this.registry = Objects.requireNonNull(registry, "registry");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public Outcome verifyPdf(byte[] pdf) {
        if (pdf == null || pdf.length == 0) {
            return outcome(Status.INVALID, "Le fichier PDF est vide ou absent.", null, "", null);
        }
        String sha = DocSignCore.sha256Hex(pdf);
        Optional<SignedDocument> entry = registry.findLatestBySha256(sha);
        DocSignCore.VerificationResult r = DocSignCore.verifyPdf(pdf, anchors, whenToCheck(entry));
        return combine(r, sha, entry, DocKind.PDF);
    }

    public Outcome verifyDetached(byte[] document, byte[] signatureFile) {
        if (document == null || document.length == 0 || signatureFile == null || signatureFile.length == 0) {
            return outcome(Status.INVALID, "Le document ou le fichier de signature est absent.", null, "", null);
        }
        String sha = DocSignCore.sha256Hex(document);
        Optional<SignedDocument> entry = registry.findLatestBySha256(sha);
        DocSignCore.VerificationResult r = DocSignCore.verifyDetached(document, signatureFile, anchors, whenToCheck(entry));
        return combine(r, sha, entry, DocKind.DETACHED);
    }

    public Optional<PublicRecord> lookup(String ref) {
        if (ref == null) return Optional.empty();
        String normalized = ref.trim().toUpperCase(Locale.ROOT);
        if (!normalized.matches("[A-Z2-7]{10}")) return Optional.empty();
        return registry.findByRef(normalized).map(d ->
                new PublicRecord(d.getRef(), d.getOrgCode(), d.getOrgName(), d.getKind(),
                        d.getSignedAt(), d.isRevoked(), d.getRevokedAt()));
    }

    /** The registry time is recorded by the server itself, so it is more trustworthy than a time inside the file. */
    private Instant whenToCheck(Optional<SignedDocument> entry) {
        return entry.map(SignedDocument::getSignedAt).orElseGet(clock::instant);
    }

    private Outcome combine(DocSignCore.VerificationResult r, String sha, Optional<SignedDocument> entry, DocKind kind) {
        SignedDocument e = entry.filter(x -> x.getKind() == kind).orElse(null);
        DocSignCore.Verdict verdict = r != null ? r.verdict() : DocSignCore.Verdict.INVALID;
        String msg = r != null ? r.message() : "Signature invalide.";

        if (verdict == DocSignCore.Verdict.AUTHENTIC) {
            if (e == null) {
                return outcome(Status.AUTHENTIC_NOT_REGISTERED,
                        "La signature est valide et vient de l'organisation, mais ce document ne figure pas dans le "
                                + "registre du site (signé avant la mise en service du registre, ou hors du site).", r, sha, null);
            }
            if (e.isRevoked()) {
                return outcome(Status.REVOKED,
                        "L'organisation a révoqué ce document : il ne doit plus être considéré comme valable.", r, sha, e);
            }
            return outcome(Status.AUTHENTIC,
                    "Document authentique : signature valide, document intact, enregistré par l'organisation.", r, sha, e);
        }
        if (verdict == DocSignCore.Verdict.MODIFIED_AFTER_SIGNING) {
            return outcome(Status.MODIFIED, msg, r, sha, e);
        }
        if (verdict == DocSignCore.Verdict.NOT_TRUSTED) {
            return outcome(Status.NOT_FROM_ORGANISATION, msg, r, sha, e);
        }
        return outcome(Status.INVALID, msg, r, sha, e);
    }

    private static Outcome outcome(Status s, String msg, DocSignCore.VerificationResult r, String sha, SignedDocument e) {
        return new Outcome(
                s,
                msg,
                r != null ? r.signerName() : null,
                r != null ? r.fingerprint() : null,
                r != null ? r.claimedTime() : null,
                sha,
                e
        );
    }
}