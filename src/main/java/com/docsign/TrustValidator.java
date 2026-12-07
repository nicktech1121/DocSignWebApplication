
package com.docsign;

import java.security.GeneralSecurityException;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/** Certificate trust decisions, shared by signature and timestamp verification. */
final class TrustValidator {

    private TrustValidator() {}

    /**
     * Validates {@code chain} (leaf first) against {@code anchors} as of {@code at}.
     * Revocation is disabled by default for offline verification; use the overload with
     * {@code checkRevocation = true} when online revocation checking is enabled.
     */
    static void validate(List<X509Certificate> chain, List<X509Certificate> anchors, Instant at)
            throws GeneralSecurityException, Verifier.VerificationException {
        validate(chain, anchors, at, false);
    }

    static void validate(List<X509Certificate> chain, List<X509Certificate> anchors, Instant at,
                         boolean checkRevocation)
            throws GeneralSecurityException, Verifier.VerificationException {
        if (chain == null || chain.isEmpty()) {
            throw new Verifier.VerificationException("Certificate chain is empty");
        }
        if (anchors == null || anchors.isEmpty()) {
            throw new Verifier.VerificationException("No trust anchor configured");
        }

        X509Certificate leaf = chain.get(0);
        Date when = Date.from(at);

        // Case A: the certificate itself is pinned as trusted (typical for self-signed or pinned certificates)
        if (anchors.contains(leaf)) {
            try {
                leaf.checkValidity(when);
            } catch (CertificateException e) {
                throw new Verifier.VerificationException("Certificate is expired or not yet valid at " + at);
            }
            return;
        }

        // Case B: PKIX path validation up to a trusted CA
        List<X509Certificate> path = new ArrayList<>(chain);
        while (path.size() > 1 && anchors.contains(path.get(path.size() - 1))) {
            path.remove(path.size() - 1); // the anchor itself must not be part of the path
        }
        Set<TrustAnchor> ta = anchors.stream().map(c -> new TrustAnchor(c, null)).collect(Collectors.toSet());
        PKIXParameters params = new PKIXParameters(ta);
        params.setRevocationEnabled(checkRevocation);
        params.setDate(when);
        CertPath cp = CertificateFactory.getInstance("X.509").generateCertPath(path);
        try {
            CertPathValidator.getInstance("PKIX").validate(cp, params);
        } catch (CertPathValidatorException e) {
            throw new Verifier.VerificationException("Certificate is NOT trusted: " + Text.safe(e.getMessage()));
        }
    }
}