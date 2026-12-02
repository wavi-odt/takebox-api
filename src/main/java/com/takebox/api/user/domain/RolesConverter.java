package com.takebox.api.user.domain;

import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;
import java.util.stream.Collectors;

/** Guarda os papéis numa coluna, separados por vírgulas ("producer,artist"). */
@Converter
public class RolesConverter implements AttributeConverter<Set<Role>, String> {

    @Override
    public String convertToDatabaseColumn(Set<Role> roles) {
        return roles == null ? "" : roles.stream().sorted().map(Role::json).collect(Collectors.joining(","));
    }

    @Override
    public Set<Role> convertToEntityAttribute(String value) {
        EnumSet<Role> set = EnumSet.noneOf(Role.class);
        if (value != null && !value.isBlank()) Arrays.stream(value.split(",")).map(Role::from).forEach(set::add);
        return set;
    }
}
