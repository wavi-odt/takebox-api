package com.takebox.api.auth.service;

import com.takebox.api.security.Secrets;
import java.time.Duration;
import java.util.Optional;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * Códigos de 6 dígitos para entrar sem palavra-passe. Valem 10 minutos e aceitam 5 tentativas;
 * à 5.ª errada o código morre. Só se guarda o hash do código.
 */
@Component
public class LoginCodes {

    static final Duration TTL = Duration.ofMinutes(10);
    static final int MAX_ATTEMPTS = 5;
    /** Entre dois envios para o mesmo email. */
    static final Duration RESEND_COOLDOWN = Duration.ofSeconds(45);

    private final StringRedisTemplate redis;

    public LoginCodes(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /** Cria um código novo (substitui o anterior). Vazio se foi pedido um há menos de 45 segundos. */
    public Optional<String> create(String email) {
        String k = key(email);
        Boolean ok = redis.opsForValue().setIfAbsent(k + ":cooldown", "1", RESEND_COOLDOWN);
        if (!Boolean.TRUE.equals(ok)) return Optional.empty();
        String code = Secrets.sixDigits();
        redis.opsForValue().set(k, Secrets.sha256(email + ":" + code), TTL);
        redis.delete(k + ":tries");
        return Optional.of(code);
    }

    /** Confere o código; se estiver certo, gasta-o. */
    public boolean verify(String email, String code) {
        String k = key(email);
        String stored = redis.opsForValue().get(k);
        if (stored == null || code == null) return false;
        Long tries = redis.opsForValue().increment(k + ":tries");
        if (tries != null && tries == 1L) redis.expire(k + ":tries", TTL);
        if (tries != null && tries > MAX_ATTEMPTS) {
            redis.delete(k);
            return false;
        }
        if (!Secrets.equal(stored, Secrets.sha256(email + ":" + code.trim()))) return false;
        // GETDEL: se dois pedidos chegarem ao mesmo tempo, só um gasta o código
        return redis.opsForValue().getAndDelete(k) != null;
    }

    private static String key(String email) {
        return "lc:" + Secrets.sha256(email);
    }
}
