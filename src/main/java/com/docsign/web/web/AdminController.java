

package com.docsign.web.web;

import com.docsign.web.domain.Role;
import com.docsign.web.domain.UserAdminService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** Account administration (administrators only, enforced by SecurityConfig and again by the service). */
@Controller
public class AdminController {

    private static final Logger log = LoggerFactory.getLogger(AdminController.class);

    private final UserAdminService admin;

    public AdminController(UserAdminService admin) {
        this.admin = admin;
    }

    @GetMapping("/admin/users")
    String users(Authentication auth, Model model) throws UserAdminService.RuleException {
        model.addAttribute("users", admin.list(auth.getName()));
        model.addAttribute("isSuperAdmin", admin.isSuperAdmin(auth.getName()));
        return "admin-users";
    }

    @PostMapping("/admin/users")
    String create(Authentication auth,
                  @RequestParam("username") String username,
                  @RequestParam("role") String role,
                  @RequestParam(value = "orgCode", required = false) String orgCode,
                  @RequestParam(value = "orgName", required = false) String orgName,
                  RedirectAttributes redirect) {
        try {
            Role r = "ADMIN".equals(role) ? Role.ADMIN : Role.SIGNER;
            UserAdminService.Created c = admin.create(auth.getName(), username, r, orgCode, orgName);
            log.warn("Account created: user={} role={} orgCode={} orgName={} by={}",
                    c.username(), r, c.orgCode(), c.orgName(), auth.getName());
            redirect.addFlashAttribute("created", c); // shown once, only in this redirect
        } catch (UserAdminService.RuleException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/users";
    }

    @PostMapping("/admin/users/reset")
    String reset(Authentication auth, @RequestParam("username") String username, RedirectAttributes redirect) {
        try {
            UserAdminService.Created c = admin.resetAccess(auth.getName(), username);
            log.warn("Access reset: user={} by={}", c.username(), auth.getName());
            redirect.addFlashAttribute("created", c);
        } catch (UserAdminService.RuleException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/users";
    }

    @PostMapping("/admin/users/enabled")
    String setEnabled(Authentication auth, @RequestParam("username") String username,
                      @RequestParam("enabled") boolean enabled, RedirectAttributes redirect) {
        try {
            admin.setEnabled(auth.getName(), username, enabled);
            log.warn("Account {}: user={} by={}", enabled ? "enabled" : "disabled", username, auth.getName());
            redirect.addFlashAttribute("ok", "Compte " + username + (enabled ? " activé." : " désactivé."));
        } catch (UserAdminService.RuleException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/users";
    }
}