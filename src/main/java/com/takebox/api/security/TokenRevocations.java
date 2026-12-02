package com.takebox.api.security;

import java.time.Duration;
import java.time.Instant;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * Faz os tokens de acesso (JWT) deixarem de valer antes de expirarem.
 * Cada token leva o id da sessão (sid); se a sessão terminou (logout, mudar a palavra-passe, apagar a conta,
 * refresh roubado), todos os tokens dela deixam de valer na hora. Um token concreto também pode ser revogado.
 */
@Component
public class TokenRevocations {

    /** Prefixo das sessões no Redis (escritas pelo RefreshTokens). */
    public static final String SESSION_PREFIX = "rs:";

    private final StringRedisTemplate redis;

    public TokenRevocations(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /** Este token deixa de valer até expirar (depois disso já não vale de qualquer forma). */
    public void revoke(String jti, Instant expiresAt, Instant now) {
        Duration ttl = Duration.between(now, expiresAt);
        if (jti == null || ttl.isNegative() || ttl.isZero()) return;
        redis.opsForValue().set("jwt:deny:" + jti, "1", ttl);
    }

    public boolean isRevoked(String jti) {
        return jti != null && Boolean.TRUE.equals(redis.hasKey("jwt:deny:" + jti));
    }

    public boolean sessionAlive(String sessionId) {
        return sessionId != null && Boolean.TRUE.equals(redis.hasKey(SESSION_PREFIX + sessionId));
    }
}
