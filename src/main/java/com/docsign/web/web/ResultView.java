
package com.docsign.web.web;

import com.docsign.web.domain.VerificationService;

/** What the verification result page displays (all texts are escaped by Thymeleaf). */
public record ResultView(String css, String title, String message, String signer, String orgCode, String orgName,
                         String fingerprint, String registeredAt, String ref, String sha256) {

    static ResultView of(VerificationService.Outcome o) {
        String css;
        String title;
        switch (o.status()) {
            case AUTHENTIC -> { css = "ok"; title = "✔ Document authentique"; }
            case AUTHENTIC_NOT_REGISTERED -> { css = "warn"; title = "⚠ Signature valide, document non enregistré"; }
            case REVOKED -> { css = "bad"; title = "✘ Document révoqué"; }
            case MODIFIED -> { css = "bad"; title = "✘ Document modifié après la signature"; }
            case NOT_FROM_ORGANISATION -> { css = "bad"; title = "✘ Ne vient pas de l'organisation"; }
            default -> { css = "bad"; title = "✘ Signature invalide"; }
        }
        var e = o.registryEntry();
        String orgCode = e == null ? null : blankToNull(e.getOrgCode());
        String orgName = e == null ? null : blankToNull(e.getOrgName());
        return new ResultView(
                css,
                title,
                o.message(),
                o.signerName(),
                orgCode,
                orgName,
                o.certificateFingerprint(),
                e == null ? null : Dates.format(e.getSignedAt()),
                e == null ? null : e.getRef(),
                o.sha256()
        );
    }

    private static String blankToNull(String value) {
        return (value == null || value.isBlank()) ? null : value.trim();
    }
}
