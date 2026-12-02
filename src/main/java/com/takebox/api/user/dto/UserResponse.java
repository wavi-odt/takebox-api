package com.takebox.api.user.dto;

import com.takebox.api.user.domain.Role;
import com.takebox.api.user.domain.User;
import java.util.List;

/** A conta como o frontend a vê (src/services/auth.ts, interface User). Nunca inclui o hash da palavra-passe. */
public record UserResponse(
        String id, String email, String name, List<Role> roles, boolean onboarded, boolean hasPassword, String pendingEmail, boolean admin) {

    public static UserResponse of(User u) {
        return new UserResponse(
                u.getId(), u.getEmail(), u.getName(), u.getRoles().stream().sorted().toList(), u.isOnboarded(), u.hasPassword(), u.getPendingEmail(), u.isAdmin());
    }
}
