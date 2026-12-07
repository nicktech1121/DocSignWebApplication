package com.docsign.web.config;

import com.docsign.web.domain.AccountService;
import com.docsign.web.domain.UserAccount;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Protects the working areas (signing, journal, administration): an employee who still has a temporary password
 * or no authenticator app is sent to the setup page, and an account disabled since login is logged out.
 */
@Component
public class SetupGuardInterceptor implements HandlerInterceptor {

    private final AccountService accounts;

    public SetupGuardInterceptor(AccountService accounts) {
        this.accounts = accounts;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        if (a == null || !a.isAuthenticated() || a instanceof AnonymousAuthenticationToken) return true; // Spring Security decides
        UserAccount u;
        try {
            u = accounts.get(a.getName());
        } catch (AccountService.RuleException e) {
            u = null;
        }
        if (u == null || !u.isEnabled()) {
            SecurityContextHolder.clearContext();
            if (request.getSession(false) != null) request.getSession(false).invalidate();
            response.sendRedirect(request.getContextPath() + "/login");
            return false;
        }
        if (u.needsSetup()) {
            response.sendRedirect(request.getContextPath() + "/account/setup");
            return false;
        }
        return true;
    }
}
