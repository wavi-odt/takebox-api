package com.takebox.api.auth.service;

import com.takebox.api.security.AuthCookies;
import com.takebox.api.security.TokenRevocations;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Clock;
import java.time.Instant;
import org.springframework.stereotype.Component;

/** Abrir, renovar e fechar sessões: junta os dois tokens e os cookies num sítio só. */
@Component
public class Sessions {

    private final AccessTokens access;
    private final RefreshTokens refresh;
    private final TokenRevocations revocations;
    private final AuthCookies cookies;
    private final Clock clock;

    public Sessions(AccessTokens access, RefreshTokens refresh, TokenRevocations revocations, AuthCookies cookies, Clock clock) {
        this.access = access;
        this.refresh = refresh;
        this.revocations = revocations;
        this.cookies = cookies;
        this.clock = clock;
    }

    /** Sessão nova depois de provar quem é (palavra-passe ou código). */
    public void open(String userId, HttpServletResponse res) {
        long authTime = clock.instant().getEpochSecond();
        RefreshTokens.Issued r = refresh.start(userId, authTime);
        AccessTokens.Issued a = access.issue(userId, r.sessionId(), authTime);
        cookies.write(res, a.value(), r.value());
    }

    /** Troca o refresh por um par novo. Falso se o refresh já não vale. */
    public boolean renew(String refreshToken, HttpServletResponse res) {
        return refresh.rotate(refreshToken).map(rot -> {
            AccessTokens.Issued a = access.issue(rot.userId(), rot.next().sessionId(), rot.authTime());
            cookies.write(res, a.value(), rot.next().value());
            return true;
        }).orElse(false);
    }

    /** Fecha esta sessão: o refresh deixa de valer e o token de acesso também (até expirar). */
    public void close(String refreshToken, String accessJti, Instant accessExpiresAt, HttpServletResponse res) {
        if (refreshToken != null) refresh.peek(refreshToken).ifPresent(p -> refresh.endSession(p[0], p[1]));
        if (accessJti != null && accessExpiresAt != null) revocations.revoke(accessJti, accessExpiresAt, clock.instant());
        cookies.clear(res);
    }

    /** Fecha todas as sessões da conta; os tokens de acesso delas deixam de valer na hora. */
    public void closeAll(String userId) {
        refresh.endAll(userId);
    }

    public void clearCookies(HttpServletResponse res) {
        cookies.clear(res);
    }
}
