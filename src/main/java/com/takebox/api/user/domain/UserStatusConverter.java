package com.takebox.api.user.domain;

import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;
import java.util.Locale;

@Converter(autoApply = true)
public class UserStatusConverter implements AttributeConverter<UserStatus, String> {

    @Override
    public String convertToDatabaseColumn(UserStatus s) {
        return (s == null ? UserStatus.ACTIVE : s).json();
    }

    @Override
    public UserStatus convertToEntityAttribute(String v) {
        return v == null ? UserStatus.ACTIVE : UserStatus.valueOf(v.toUpperCase(Locale.ROOT));
    }
}
