package com.takebox.api.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.takebox.api.common.error.ErrorResponse;
import com.takebox.api.settings.SettingsService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Modo de manutenção: com a definição ligada, só os admins usam a API.
 * Continuam abertos o login, as definições públicas e o GET /me (para o frontend mostrar o aviso).
 */
public class MaintenanceFilter extends OncePerRequestFilter {

    private final SettingsService settings;
    private final ObjectMapper json;

    public MaintenanceFilter(SettingsService settings, ObjectMapper json) {
        this.settings = settings;
        this.json = json;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        String path = req.getRequestURI();
        boolean open = !path.startsWith("/api/")
                || path.startsWith("/api/v1/auth/")
                || path.startsWith("/api/v1/admin/")
                || path.equals("/api/v1/settings/public")
                || (path.equals("/api/v1/me") && "GET".equals(req.getMethod()));
        if (open || !settings.get().maintenance() || isAdmin()) {
            chain.doFilter(req, res);
            return;
        }
        res.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
        res.setContentType(MediaType.APPLICATION_JSON_VALUE);
        res.setHeader("Retry-After", "300");
        json.writeValue(res.getOutputStream(), ErrorResponse.of("maintenance"));
    }

    private static boolean isAdmin() {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        return a != null && a.getAuthorities().stream().anyMatch(g -> "ROLE_ADMIN".equals(g.getAuthority()));
    }
}
