
package com.docsign.web.web;

import com.docsign.web.domain.DocKind;
import com.docsign.web.domain.RevocationService;
import com.docsign.web.domain.SignatureRegistry;
import com.docsign.web.domain.SignedDocument;
import com.docsign.web.domain.UserAccount;
import com.docsign.web.domain.UserDirectory;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** Internal journal: an employee sees his own signatures, an administrator sees all signatures of his organisation and may revoke. */
@Controller
public class JournalController {

    private static final Logger log = LoggerFactory.getLogger(JournalController.class);

    private final SignatureRegistry registry;
    private final RevocationService revocation;
    private final UserDirectory users;

    public JournalController(SignatureRegistry registry, RevocationService revocation, UserDirectory users) {
        this.registry = registry;
        this.revocation = revocation;
        this.users = users;
    }

    @GetMapping("/journal")
    String journal(Authentication auth, Model model) {
        boolean admin = auth != null && auth.getAuthorities().stream()
                .anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()));
        String username = auth != null ? auth.getName() : "";
        String orgCode = resolveCurrentOrgCode(auth);

        List<SignedDocument> entries;
        if (orgCode == null) {
            entries = List.of();
        } else if (admin) {
            entries = registry.recentByOrg(orgCode, 200);
        } else {
            entries = registry.recentBy(username, 200).stream()
                    .filter(d -> orgCode.equalsIgnoreCase(d.getOrgCode()))
                    .toList();
        }

        model.addAttribute("entries", entries.stream().map(JournalController::row).toList());
        model.addAttribute("admin", admin);
        model.addAttribute("orgCode", orgCode);
        return "journal";
    }

    private String resolveCurrentOrgCode(Authentication auth) {
        if (auth == null || auth.getName() == null || auth.getName().isBlank()) {
            return null;
        }
        return users.findByUsername(auth.getName().trim())
                .map(UserAccount::getOrgCode)
                .filter(code -> code != null && !code.isBlank())
                .map(code -> code.trim().toUpperCase())
                .orElse(null);
    }

    /** One line of the journal, with ready-to-display text. */
    public record Row(String ref, String date, String kind, String fileName, String signedBy,
                      boolean revoked, String revokedInfo) {}

    private static Row row(SignedDocument d) {
        String info = d.isRevoked()
                ? "Révoqué le " + Dates.format(d.getRevokedAt()) + " par " + d.getRevokedBy()
                        + " : " + d.getRevokeReason()
                : "";
        String kindLabel = d.getKind() == DocKind.PDF
                ? "PDF / Signed PDF"
                : "Fichier + .sig / Detached";
        return new Row(d.getRef(), Dates.format(d.getSignedAt()), kindLabel,
                d.getFileName(), d.getSignedBy(), d.isRevoked(), info);
    }

    @PostMapping("/journal/{ref}/revoke")
    String revoke(@PathVariable String ref,
                  @RequestParam("reason") String reason,
                  Authentication auth,
                  RedirectAttributes redirect) {
        if (auth == null || !auth.isAuthenticated() || auth.getName() == null || auth.getName().isBlank()) {
            redirect.addFlashAttribute("error", "Authentification requise.");
            return "redirect:/login";
        }
        try {
            revocation.revoke(auth.getName(), ref, reason);
            log.warn("Document revoked: ref={} by={}", ref, auth.getName());
            redirect.addFlashAttribute("ok", "Document " + ref + " révoqué.");
        } catch (RevocationService.RuleException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/journal";
    }
}