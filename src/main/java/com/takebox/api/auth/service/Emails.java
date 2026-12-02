package com.takebox.api.auth.service;

import com.takebox.api.common.error.ApiException;
import java.util.Locale;
import java.util.regex.Pattern;

/** Normaliza e valida emails (minúsculas, sem espaços, formato razoável, até 254 caracteres). */
public final class Emails {

    private static final Pattern FORMAT = Pattern.compile("^[^\\s@]{1,64}@[^\\s@]+\\.[^\\s@]{2,}$");

    private Emails() {}

    public static String normalize(String email) {
        String e = email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
        if (e.length() > 254 || !FORMAT.matcher(e).matches()) throw ApiException.badRequest("invalid_email");
        return e;
    }
}
