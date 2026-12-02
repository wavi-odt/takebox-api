package com.takebox.api.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.takebox.api.common.error.ErrorResponse;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.MediaType;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.csrf.CsrfException;
import org.springframework.stereotype.Component;

/** Respostas 401 e 403 em JSON, no mesmo formato dos outros erros. */
@Component
public class JsonSecurityHandlers {

    private final ObjectMapper json;

    public JsonSecurityHandlers(ObjectMapper json) {
        this.json = json;
    }

    public AuthenticationEntryPoint entryPoint() {
        return (req, res, e) -> write(res, HttpServletResponse.SC_UNAUTHORIZED, "unauthenticated");
    }

    public AccessDeniedHandler accessDenied() {
        return (req, res, e) -> write(res, HttpServletResponse.SC_FORBIDDEN, e instanceof CsrfException ? "csrf" : "forbidden");
    }

    private void write(HttpServletResponse res, int status, String code) throws IOException {
        res.setStatus(status);
        res.setContentType(MediaType.APPLICATION_JSON_VALUE);
        json.writeValue(res.getOutputStream(), ErrorResponse.of(code));
    }
}
