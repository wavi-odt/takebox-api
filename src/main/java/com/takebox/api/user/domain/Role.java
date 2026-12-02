package com.takebox.api.user.domain;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Locale;

/** Papéis de criador. Uma conta sem papéis é de quem só ouve o que lhe partilham. */
public enum Role {
    PRODUCER,
    ARTIST;

    @JsonValue
    public String json() {
        return name().toLowerCase(Locale.ROOT);
    }

    @JsonCreator
    public static Role from(String value) {
        return Role.valueOf(value.trim().toUpperCase(Locale.ROOT));
    }
}
