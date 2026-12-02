package com.takebox.api.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/** Configuração própria do Takebox (prefixo "takebox" no application.yml). Validada no arranque. */
@Validated
@ConfigurationProperties(prefix = "takebox")
public record AppProperties(
        @NotBlank String frontendUrl,
        @NotEmpty List<String> allowedOrigins,
        @Valid @NotNull Jwt jwt,
        @Valid @NotNull Cookies cookies,
        @Valid @NotNull Mail mail) {

    public record Jwt(
            @NotBlank String secret,
            @NotBlank String issuer,
            @NotBlank String audience,
            @NotNull Duration accessTtl,
            @NotNull Duration refreshTtl,
            @NotNull Duration refreshReuseGrace) {}

    public record Cookies(boolean secure, String domain) {}

    public record Mail(@NotBlank String mode, @NotBlank String from) {}
}
