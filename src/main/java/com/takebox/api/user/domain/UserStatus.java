package com.takebox.api.user.domain;

import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Locale;

/** Uma conta suspensa não consegue entrar nem renovar a sessão. */
public enum UserStatus {
    ACTIVE,
    SUSPENDED;

    @JsonValue
    public String json() {
        return name().toLowerCase(Locale.ROOT);
    }
}
