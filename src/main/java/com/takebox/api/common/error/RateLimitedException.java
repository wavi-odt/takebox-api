package com.takebox.api.common.error;

import java.time.Duration;
import org.springframework.http.HttpStatus;

/** Demasiadas tentativas: 429, com o tempo de espera no cabeçalho Retry-After. */
public class RateLimitedException extends ApiException {

    private final Duration retryAfter;

    public RateLimitedException(Duration retryAfter) {
        super(HttpStatus.TOO_MANY_REQUESTS, "rate_limited");
        this.retryAfter = retryAfter;
    }

    public Duration retryAfter() {
        return retryAfter;
    }
}
