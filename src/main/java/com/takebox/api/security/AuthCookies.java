package com.takebox.api.security;

import com.takebox.api.config.AppProperties;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

/**
 * Os dois cookies de sessão. Ambos httpOnly (o JavaScript nunca os lê) e Secure em produção.
 * O de acesso vai para toda a API; o de refresh só para /api/v1/auth e com SameSite=Strict.
 */
@Component
public class AuthCookies {

    public static final String ACCESS = "tb_access";
    public static final String REFRESH = "tb_refresh";
    private static final String ACCESS_PATH = "/api";
    private static final String REFRESH_PATH = "/api/v1/auth";

    private final AppProperties props;

    public AuthCookies(AppProperties props) {
        this.props = props;
    }

    public void write(HttpServletResponse res, String accessToken, String refreshToken) {
        res.addHeader(HttpHeaders.SET_COOKIE, cookie(ACCESS, accessToken, ACCESS_PATH, "Lax", props.jwt().accessTtl()).toString());
        res.addHeader(HttpHeaders.SET_COOKIE, cookie(REFRESH, refreshToken, REFRESH_PATH, "Strict", props.jwt().refreshTtl()).toString());
    }

    public void clear(HttpServletResponse res) {
        res.addHeader(HttpHeaders.SET_COOKIE, cookie(ACCESS, "", ACCESS_PATH, "Lax", Duration.ZERO).toString());
        res.addHeader(HttpHeaders.SET_COOKIE, cookie(REFRESH, "", REFRESH_PATH, "Strict", Duration.ZERO).toString());
    }

    public static Optional<String> read(HttpServletRequest req, String name) {
        Cookie[] cookies = req.getCookies();
        if (cookies == null) return Optional.empty();
        return Arrays.stream(cookies)
                .filter(c -> name.equals(c.getName()) && c.getValue() != null && !c.getValue().isBlank())
                .map(Cookie::getValue)
                .findFirst();
    }

    private ResponseCookie cookie(String name, String value, String path, String sameSite, Duration maxAge) {
        ResponseCookie.ResponseCookieBuilder b = ResponseCookie.from(name, value)
                .httpOnly(true)
                .secure(props.cookies().secure())
                .path(path)
                .sameSite(sameSite)
                .maxAge(maxAge);
        String domain = props.cookies().domain();
        if (domain != null && !domain.isBlank()) b.domain(domain);
        return b.build();
    }
}
