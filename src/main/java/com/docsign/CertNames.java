package com.docsign;

import java.security.cert.X509Certificate;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

/** Extracts a display name from a certificate. */
final class CertNames {

    private CertNames() {}

    static String commonName(X509Certificate cert) {
        try {
            for (Rdn rdn : new LdapName(cert.getSubjectX500Principal().getName()).getRdns()) {
                if ("CN".equalsIgnoreCase(rdn.getType())) return Text.safe(String.valueOf(rdn.getValue()));
            }
        } catch (InvalidNameException ignored) {
            // fall back to the full subject
        }
        return Text.safe(cert.getSubjectX500Principal().getName());
    }
}
