package com.takebox.api.auth.service;

import com.takebox.api.common.error.ApiException;
import java.util.Locale;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Regras da palavra-passe (alinhadas com o NIST 800-63B): pelo menos 8 caracteres, no máximo 128
 * (o Argon2 com textos enormes serviria para atacar o servidor), não pode ser o email nem das mais usadas.
 * Sem regras de "uma maiúscula e um símbolo": só tornam as palavras-passe previsíveis.
 */
@Component
public class PasswordPolicy {

    private static final Set<String> COMMON = Set.of(
            "password", "password1", "12345678", "123456789", "1234567890", "qwertyui", "qwerty123",
            "iloveyou", "11111111", "00000000", "abcd1234", "takebox1", "takebox123", "palavrapasse",
            "password123", "admin123", "welcome1", "letmein1", "87654321", "aaaaaaaa");

    public void check(String password, String email) {
        if (password == null || password.length() < 8 || password.length() > 128) throw ApiException.badRequest("weak_password");
        String lower = password.toLowerCase(Locale.ROOT);
        if (COMMON.contains(lower)) throw ApiException.badRequest("weak_password");
        if (email != null) {
            String local = email.split("@", 2)[0].toLowerCase(Locale.ROOT);
            if (lower.equals(email.toLowerCase(Locale.ROOT)) || (local.length() >= 4 && lower.equals(local)))
                throw ApiException.badRequest("weak_password");
        }
        if (password.chars().distinct().count() < 3) throw ApiException.badRequest("weak_password");
    }
}
