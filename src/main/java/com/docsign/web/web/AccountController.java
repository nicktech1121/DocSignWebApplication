package com.docsign.web.web;

import com.docsign.DocSignCore;
import com.docsign.web.config.DocSignProperties;
import com.docsign.web.domain.AccountService;
import com.docsign.web.domain.UserAccount;
import jakarta.servlet.http.HttpSession;
import java.time.Clock;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** Own account: password change and authenticator enrolment (mandatory before any signing). */
@Controller
public class AccountController {

    private static final String PENDING = "pendingTotpSecret";

    private final AccountService accounts;
    private final DocSignProperties props;
    private final Clock clock;

    public AccountController(AccountService accounts, DocSignProperties props, Clock clock) {
        this.accounts = accounts;
        this.props = props;
        this.clock = clock;
    }

    @GetMapping("/account/setup")
    String setup(Authentication auth, HttpSession session, Model model) throws AccountService.RuleException {
        UserAccount u = accounts.get(auth.getName());
        model.addAttribute("mustChangePassword", u.isMustChangePassword());
        model.addAttribute("totpEnabled", u.isTotpEnabled());
        if (!u.isMustChangePassword() && !u.isTotpEnabled()) {
            String secret = (String) session.getAttribute(PENDING);
            if (secret == null) {
                secret = accounts.beginTotpEnrolment();
                session.setAttribute(PENDING, secret);
            }
            String uri = accounts.otpAuthUri(props.getOrganisationName(), u.getUsername(), secret);
            model.addAttribute("qr", DocSignCore.qrSvgDataUri(uri));
            model.addAttribute("secret", secret);
        }
        return "account-setup";
    }

    @PostMapping("/account/password")
    String changePassword(Authentication auth, @RequestParam("current") String current,
                          @RequestParam("password") String password, @RequestParam("confirm") String confirm,
                          RedirectAttributes redirect) {
        try {
            if (!password.equals(confirm)) throw new AccountService.RuleException("Les deux mots de passe ne sont pas identiques.");
            accounts.changePassword(auth.getName(), current, password);
            redirect.addFlashAttribute("ok", "Mot de passe modifié.");
        } catch (AccountService.RuleException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/account/setup";
    }

    @PostMapping("/account/totp")
    String enableTotp(Authentication auth, HttpSession session, @RequestParam("code") String code, RedirectAttributes redirect) {
        String secret = (String) session.getAttribute(PENDING);
        try {
            if (secret == null) throw new AccountService.RuleException("Session expirée : recommencez.");
            accounts.confirmTotpEnrolment(auth.getName(), secret, code, clock.instant());
            session.removeAttribute(PENDING);
            redirect.addFlashAttribute("ok", "Double authentification activée. Votre compte est prêt.");
            return "redirect:/sign";
        } catch (AccountService.RuleException e) {
            redirect.addFlashAttribute("error", e.getMessage());
            return "redirect:/account/setup";
        }
    }
}
