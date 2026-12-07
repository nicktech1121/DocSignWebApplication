package com.docsign.web.domain;

/** Port: password hashing (BCrypt in the application). */
public interface PasswordHasher {
    String hash(String rawPassword);
    boolean matches(String rawPassword, String hash);
}
