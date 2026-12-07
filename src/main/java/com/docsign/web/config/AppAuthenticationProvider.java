package com.docsign.web.config;

import com.docsign.web.domain.AuthService;
import java.time.Clock;
import java.util.List;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Component;

/** Thin adapter: Spring Security asks, {@link AuthService} (unit tested) decides. */
@Component
public class AppAuthenticationProvider implements AuthenticationProvider {

    private final AuthService auth;
    private final Clock clock;

    public AppAuthenticationProvider(AuthService auth, Clock clock) {
        this.auth = auth;
        this.clock = clock;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        Object credentials = authentication.getCredentials();
        String password = credentials == null ? "" : credentials.toString();
        LoginDetails details = authentication.getDetails() instanceof LoginDetails d ? d : new LoginDetails("unknown", null);
        try {
            AuthService.Principal p = auth.authenticate(authentication.getName(), password, details.code(),
                    details.remoteAddress(), clock.instant());
            List<GrantedAuthority> authorities = List.of(new SimpleGrantedAuthority("ROLE_" + p.role().name()));
            UsernamePasswordAuthenticationToken result =
                    UsernamePasswordAuthenticationToken.authenticated(p.username(), null, authorities);
            result.setDetails(new LoginDetails(details.remoteAddress(), null)); // the code must not stay in the session
            return result;
        } catch (AuthService.AuthException e) {
            throw new BadCredentialsException(e.getMessage());
        }
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication);
    }
}
