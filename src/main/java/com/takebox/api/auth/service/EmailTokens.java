package com.takebox.api.auth.service;

import com.takebox.api.security.Secrets;
import java.time.Duration;
import java.util.Optional;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * Tokens de uso único para links enviados por email (confirmar email, mudar email, repor palavra-passe).
 * Só o hash fica no Redis; o token só existe no email.
 */
@Component
public class EmailTokens {

    public enum Purpose {
        VERIFY_EMAIL(Duration.ofHours(24)),
        CHANGE_EMAIL(Duration.ofHours(24)),
        RESET_PASSWORD(Duration.ofMinutes(30));

        final Duration ttl;

        Purpose(Duration ttl) {
            this.ttl = ttl;
        }
    }

    private final StringRedisTemplate redis;

    public EmailTokens(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /** Cria um token para esta conta; um token novo do mesmo tipo invalida o anterior. */
    public String create(Purpose purpose, String userId, String payload) {
        String token = Secrets.token();
        String hash = Secrets.sha256(token);
        String latest = "et:" + purpose + ":user:" + userId;
        String previous = redis.opsForValue().get(latest);
        if (previous != null) redis.delete("et:" + purpose + ":" + previous);
        redis.opsForValue().set("et:" + purpose + ":" + hash, userId + "|" + (payload == null ? "" : payload), purpose.ttl);
        redis.opsForValue().set(latest, hash, purpose.ttl);
        return token;
    }

    public record Claim(String userId, String payload) {}

    /** Gasta o token (uso único). Vazio se não existe ou expirou. */
    public Optional<Claim> consume(Purpose purpose, String token) {
        if (token == null || token.isBlank() || token.length() > 100) return Optional.empty();
        String v = redis.opsForValue().getAndDelete("et:" + purpose + ":" + Secrets.sha256(token));
        if (v == null) return Optional.empty();
        String[] parts = v.split("\\|", 2);
        redis.delete("et:" + purpose + ":user:" + parts[0]);
        return Optional.of(new Claim(parts[0], parts.length > 1 && !parts[1].isEmpty() ? parts[1] : null));
    }
}
