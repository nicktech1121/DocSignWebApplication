package com.docsign.web.config;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.http.HttpStatus;
import org.springframework.web.multipart.MaxUploadSizeExceededException;

/** Data shown on every page (organisation name, who is logged in) and friendly upload-size error. */
@ControllerAdvice
public class GlobalAdvice {

    public record Nav(String username, boolean admin, boolean signer) {}

    private final DocSignProperties props;

    public GlobalAdvice(DocSignProperties props) {
        this.props = props;
    }

    @ModelAttribute("orgName")
    String orgName() {
        return props.getOrganisationName();
    }

    @ModelAttribute("nav")
    Nav nav(Authentication a) {
        if (a == null || !a.isAuthenticated() || a instanceof AnonymousAuthenticationToken) return new Nav(null, false, false);
        boolean admin = false, signer = false;
        for (GrantedAuthority g : a.getAuthorities()) {
            if ("ROLE_ADMIN".equals(g.getAuthority())) admin = true;
            if ("ROLE_SIGNER".equals(g.getAuthority())) signer = true;
        }
        return new Nav(a.getName(), admin, signer || admin);
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    @ResponseStatus(HttpStatus.PAYLOAD_TOO_LARGE)
    String tooLarge(Model model) {
        model.addAttribute("message", "Le fichier dépasse la taille maximale autorisée (" + props.getMaxUploadMb() + " Mo).");
        return "problem";
    }
}
