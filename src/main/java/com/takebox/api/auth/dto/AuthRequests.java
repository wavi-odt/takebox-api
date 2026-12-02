package com.takebox.api.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/** Corpos dos pedidos de /api/v1/auth. Os limites de tamanho cortam abusos antes de chegar à lógica. */
public final class AuthRequests {

    private AuthRequests() {}

    public record Signup(@NotBlank @Size(max = 254) String email, @NotBlank @Size(max = 128) String password) {}

    public record Login(@NotBlank @Size(max = 254) String email, @NotBlank @Size(max = 128) String password) {}

    public record RequestCode(@NotBlank @Size(max = 254) String email) {}

    public record VerifyCode(
            @NotBlank @Size(max = 254) String email,
            @NotBlank @Pattern(regexp = "\\s*\\d{6}\\s*") String code,
            @Size(max = 60) String name) {}

    public record RequestPasswordReset(@NotBlank @Size(max = 254) String email) {}

    public record ConfirmPasswordReset(@NotBlank @Size(max = 100) String token, @NotBlank @Size(max = 128) String password) {}

    public record EmailToken(@NotBlank @Size(max = 100) String token) {}
}
