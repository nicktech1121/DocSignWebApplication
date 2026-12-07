
package com.docsign.web.security;

import java.util.Objects;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

@Component
public class TenantContext {

    public String currentUsername() {
        Authentication auth = authenticated();
        String name = auth.getName();
        if (name == null || name.isBlank()) {
            throw new AccessDeniedException("Identifiant utilisateur introuvable.");
        }
        return name;
    }

    public String currentOrgCode() {
        Authentication auth = authenticated();
        Object principal = auth.getPrincipal();

        // Adaptez cet appel si votre principal expose getOrgCode() ou getOrganisation().getOrgCode()
        if (principal instanceof OrgBoundPrincipal bound) {
            String code = bound.orgCode();
            if (code != null && !code.isBlank()) {
                return code.trim().toUpperCase();
            }
        }
        throw new AccessDeniedException("Aucune organisation active associée au compte connecté.");
    }

    public boolean isSuperAdmin() {
        Authentication auth = authenticated();
        return auth.getAuthorities().stream()
            .anyMatch(a -> "ROLE_SUPER_ADMIN".equals(a.getAuthority()));
    }

    public boolean isOrgAdmin() {
        Authentication auth = authenticated();
        return auth.getAuthorities().stream()
            .anyMatch(a -> "ROLE_ORG_ADMIN".equals(a.getAuthority()));
    }

    private Authentication authenticated() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            throw new AccessDeniedException("Authentification requise.");
        }
        return Objects.requireNonNull(auth);
    }

    public interface OrgBoundPrincipal {
        String orgCode();
    }
}