package com.takebox.api.user.dto;

import com.takebox.api.user.domain.Role;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Set;

/** Corpos dos pedidos de /api/v1/me. */
public final class MeRequests {

    private MeRequests() {}

    /** PATCH /me: só muda o que vier (null = não mexe). */
    public record Update(@Size(min = 1, max = 60) String name, @Size(max = 2) Set<Role> roles, Boolean onboarded) {}

    public record ChangeEmail(@NotBlank @Size(max = 254) String email, @Size(max = 128) String password) {}

    public record ChangePassword(@Size(max = 128) String currentPassword, @NotBlank @Size(max = 128) String password) {}

    public record Delete(@Size(max = 128) String password) {}
}
