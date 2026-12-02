package com.takebox.api.common.error;

import java.util.Map;

/** O formato de todos os erros: { "code": "...", "fields": { "email": "invalid" } }. */
public record ErrorResponse(String code, Map<String, String> fields) {

    public static ErrorResponse of(String code) {
        return new ErrorResponse(code, null);
    }
}
