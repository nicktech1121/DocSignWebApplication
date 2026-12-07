package com.docsign.web.domain;

import java.util.Locale;
import java.util.Set;

/** Minimal but effective password rules. */
public final class PasswordPolicy {

    private static final Set<String> COMMON = Set.of("password1234", "motdepasse123", "123456789012", "azertyuiop12",
            "qwertyuiop12", "administrator", "changeme1234", "organisation1");

    private PasswordPolicy() {}

    /** @return null when acceptable, otherwise a message in French for the user */
    public static String problem(String password, String username) {
        if (password == null || password.length() < 12) return "Le mot de passe doit contenir au moins 12 caractères.";
        if (password.length() > 128) return "Le mot de passe est trop long (128 caractères maximum).";
        String lower = password.toLowerCase(Locale.ROOT);
        if (username != null && username.trim().length() >= 3 && lower.contains(username.toLowerCase(Locale.ROOT))) {
            return "Le mot de passe ne doit pas contenir l'identifiant.";
        }
        if (COMMON.contains(lower)) return "Ce mot de passe est trop courant.";
        int classes = 0;
        if (password.chars().anyMatch(Character::isLowerCase)) classes++;
        if (password.chars().anyMatch(Character::isUpperCase)) classes++;
        if (password.chars().anyMatch(Character::isDigit)) classes++;
        if (password.chars().anyMatch(c -> !Character.isLetterOrDigit(c))) classes++;
        if (classes < 3 && password.length() < 16) {
            return "Utilisez au moins 3 types de caractères (minuscules, majuscules, chiffres, symboles) ou 16 caractères.";
        }
        return null;
    }
}
