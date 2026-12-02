package com.takebox.api.auth.service;

import com.takebox.api.common.error.RateLimitedException;
import com.takebox.api.security.Secrets;
import java.time.Duration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * Limite de tentativas por janela fixa, no Redis (partilhado entre instâncias da API).
 * As chaves com emails guardam só o hash, para não ficarem emails em claro no Redis.
 */
@Component
public class RateLimiter {

    private final StringRedisTemplate redis;

    public RateLimiter(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /** Conta mais uma tentativa; passa do limite e lança 429 com o tempo de espera. */
    public void hit(String bucket, String key, int max, Duration window) {
        String k = "rl:" + bucket + ":" + Secrets.sha256(key);
        Long n = redis.opsForValue().increment(k);
        if (n != null && n == 1L) redis.expire(k, window);
        if (n != null && n > max) {
            Long ttl = redis.getExpire(k);
            // se a chave ficou sem validade (falha entre o INCR e o EXPIRE), repõe-na
            if (ttl == null || ttl < 0) {
                redis.expire(k, window);
                ttl = window.toSeconds();
            }
            throw new RateLimitedException(Duration.ofSeconds(ttl));
        }
    }

    /** Apaga o contador (ex. depois de entrar bem, as tentativas falhadas desse email deixam de contar). */
    public void reset(String bucket, String key) {
        redis.delete("rl:" + bucket + ":" + Secrets.sha256(key));
    }
}
