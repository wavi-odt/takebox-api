package com.takebox.api.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;

/**
 * Lê o token de acesso do cookie tb_access (nunca do cabeçalho Authorization).
 * Nas rotas de /api/v1/auth não lê nada: entrar ou renovar a sessão não pode falhar por causa de um token velho.
 */
public class CookieTokenResolver implements BearerTokenResolver {

    @Override
    public String resolve(HttpServletRequest request) {
        if (request.getRequestURI().startsWith("/api/v1/auth/")) return null;
        return AuthCookies.read(request, AuthCookies.ACCESS).orElse(null);
    }
}
