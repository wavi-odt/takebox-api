package com.takebox.api.auth.service;

import com.takebox.api.config.AppProperties;
import com.takebox.api.security.Secrets;
import com.takebox.api.security.TokenRevocations;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * Tokens de refresh: valores aleatórios (não JWT), guardados no Redis só como hash.
 *
 * Cada login abre uma sessão. Cada refresh gasta o token e dá um novo da mesma sessão (rotação).
 * Se um token já gasto voltar a aparecer depois da folga, alguém o copiou: a sessão inteira cai.
 *
 * Chaves:
 *   rt:{hash}       -> "userId|sessionId"   (validade do refresh)
 *   rt:{hash}:used  -> epoch ms do primeiro uso (marcado com SET NX, atómico)
 *   rs:{sessionId}  -> "userId|authTime"    (a sessão existe; apagar = terminar a sessão)
 *   ru:{userId}     -> conjunto de sessões  (para terminar todas)
 */
@Component
public class RefreshTokens {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokens.class);
    private static final String RS = TokenRevocations.SESSION_PREFIX;

    private final StringRedisTemplate redis;
    private final AppProperties props;
    private final Clock clock;

    public RefreshTokens(StringRedisTemplate redis, AppProperties props, Clock clock) {
        this.redis = redis;
        this.props = props;
        this.clock = clock;
    }

    public record Issued(String value, String sessionId) {}

    /** userId e authTime (epoch s do login desta sessão, para pedir login recente em ações sensíveis). */
    public record Rotated(String userId, long authTime, Issued next) {}

    /**
     * Abre uma sessão nova com o primeiro token. A sessão dura no máximo refreshTtl desde o login,
     * mesmo que o refresh seja usado todos os dias (validade absoluta).
     */
    public Issued start(String userId, long authTime) {
        String sessionId = UUID.randomUUID().toString();
        Duration ttl = props.jwt().refreshTtl();
        redis.opsForValue().set(RS + sessionId, userId + "|" + authTime, ttl);
        redis.opsForSet().add("ru:" + userId, sessionId);
        redis.expire("ru:" + userId, ttl);
        return new Issued(store(userId, sessionId), sessionId);
    }

    /**
     * Gasta o token e devolve um novo da mesma sessão. Vazio se o token não vale
     * (expirou, a sessão terminou, ou foi reutilizado — neste caso a sessão é terminada).
     */
    public Optional<Rotated> rotate(String token) {
        String hash = Secrets.sha256(token);
        String owner = redis.opsForValue().get("rt:" + hash);
        if (owner == null) return Optional.empty();
        String[] parts = owner.split("\\|", 2);
        String userId = parts[0];
        String sessionId = parts[1];
        String session = redis.opsForValue().get(RS + sessionId);
        if (session == null) return Optional.empty();
        long authTime = Long.parseLong(session.split("\\|", 2)[1]);

        Duration ttl = remaining(hash);
        long now = clock.millis();
        Boolean first = redis.opsForValue().setIfAbsent("rt:" + hash + ":used", String.valueOf(now), ttl);
        if (!Boolean.TRUE.equals(first)) {
            String usedAt = redis.opsForValue().get("rt:" + hash + ":used");
            boolean withinGrace = usedAt != null && now - Long.parseLong(usedAt) < props.jwt().refreshReuseGrace().toMillis();
            if (!withinGrace) {
                log.warn("Refresh token reutilizado: a sessão {} foi terminada", sessionId);
                endSession(userId, sessionId);
                return Optional.empty();
            }
        }
        return Optional.of(new Rotated(userId, authTime, new Issued(store(userId, sessionId), sessionId)));
    }

    /** O dono de um token ainda válido (sem o gastar), para o logout. */
    public Optional<String[]> peek(String token) {
        String owner = redis.opsForValue().get("rt:" + Secrets.sha256(token));
        return owner == null ? Optional.empty() : Optional.of(owner.split("\\|", 2));
    }

    /** Uma sessão aberta: quando entrou (epoch s). */
    public record SessionInfo(String id, long authTime) {}

    /** As sessões abertas de uma conta (para o admin ver e terminar). */
    public java.util.List<SessionInfo> list(String userId) {
        Set<String> ids = redis.opsForSet().members("ru:" + userId);
        if (ids == null) return java.util.List.of();
        java.util.List<SessionInfo> out = new java.util.ArrayList<>();
        for (String id : ids) {
            String v = redis.opsForValue().get(RS + id);
            if (v == null) redis.opsForSet().remove("ru:" + userId, id);
            else out.add(new SessionInfo(id, Long.parseLong(v.split("\\|", 2)[1])));
        }
        out.sort(java.util.Comparator.comparingLong(SessionInfo::authTime).reversed());
        return out;
    }

    public void endSession(String userId, String sessionId) {
        redis.delete(RS + sessionId);
        redis.opsForSet().remove("ru:" + userId, sessionId);
    }

    /** Termina todas as sessões da conta (mudar a palavra-passe, apagar a conta, sair de todo o lado). */
    public void endAll(String userId) {
        Set<String> sessions = redis.opsForSet().members("ru:" + userId);
        if (sessions != null) sessions.forEach(s -> redis.delete(RS + s));
        redis.delete("ru:" + userId);
    }

    private String store(String userId, String sessionId) {
        String token = Secrets.token();
        redis.opsForValue().set("rt:" + Secrets.sha256(token), userId + "|" + sessionId, props.jwt().refreshTtl());
        return token;
    }

    private Duration remaining(String hash) {
        Long s = redis.getExpire("rt:" + hash);
        return s == null || s <= 0 ? props.jwt().refreshTtl() : Duration.ofSeconds(s);
    }
}
