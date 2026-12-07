
package com.docsign.web.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;

/**
 * Who may do what:
 *  - everybody: home page, verification, organisation certificate, registry lookup by reference;
 *  - SIGNER or ADMIN: signing and the journal; ADMIN only: accounts and revocation;
 *  - anything not listed is refused.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Value("${spring.h2.console.enabled:false}")
    private boolean h2ConsoleEnabled;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, AppAuthenticationProvider provider) throws Exception {
        http
            .authenticationProvider(provider)
            .sessionManagement(session -> session
                .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                .sessionFixation(fix -> fix.migrateSession()))
            .authorizeHttpRequests(auth -> {
                auth.requestMatchers("/", "/verify", "/verify/**", "/v/**", "/certificate", "/certificate.pem",
                        "/login", "/css/**", "/error").permitAll();
                if (h2ConsoleEnabled) {
                    auth.requestMatchers("/h2-console/**").permitAll();
                }
                auth.requestMatchers("/admin/**").hasRole("ADMIN")
                    .requestMatchers(HttpMethod.POST, "/journal/*/revoke").hasRole("ADMIN")
                    .requestMatchers("/sign", "/sign/**", "/journal", "/journal/**").hasAnyRole("SIGNER", "ADMIN")
                    .requestMatchers("/account", "/account/**").authenticated()
                    .anyRequest().denyAll();
            })
            .formLogin(form -> form
                .loginPage("/login")
                .authenticationDetailsSource(request -> new LoginDetails(request.getRemoteAddr(), request.getParameter("code")))
                .defaultSuccessUrl("/", false)
                .failureUrl("/login?error")
                .permitAll())
            .logout(logout -> logout
                .logoutUrl("/logout")
                .logoutSuccessUrl("/")
                .invalidateHttpSession(true)
                .deleteCookies("JSESSIONID"))
            .headers(headers -> {
                if (h2ConsoleEnabled) {
                    headers.contentSecurityPolicy(csp -> csp.policyDirectives(
                        "default-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'self'"));
                    headers.frameOptions(frame -> frame.sameOrigin());
                } else {
                    headers.contentSecurityPolicy(csp -> csp.policyDirectives(
                        "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; "
                            + "base-uri 'none'; frame-ancestors 'none'"));
                    headers.frameOptions(frame -> frame.deny());
                }
                headers.contentTypeOptions(contentType -> {})
                    .referrerPolicy(ref -> ref.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
                    .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31_536_000));
            });

        if (h2ConsoleEnabled) {
            http.csrf(csrf -> csrf.ignoringRequestMatchers("/h2-console/**"));
        }

        return http.build();
    }
}