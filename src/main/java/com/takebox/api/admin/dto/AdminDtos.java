package com.takebox.api.admin.dto;

import com.takebox.api.audit.AuditEntry;
import com.takebox.api.user.domain.Role;
import com.takebox.api.user.domain.User;
import com.takebox.api.user.domain.UserStatus;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Set;

/** O que entra e sai de /api/v1/admin. */
public final class AdminDtos {

    private AdminDtos() {}

    public record AdminUser(
            String id, String email, String name, List<Role> roles, boolean admin, UserStatus status, String suspendedReason,
            boolean emailVerified, boolean hasPassword, boolean onboarded, String pendingEmail, Instant createdAt, Instant lastLoginAt) {

        public static AdminUser of(User u) {
            return new AdminUser(u.getId(), u.getEmail(), u.getName(), u.getRoles().stream().sorted().toList(), u.isAdmin(), u.getStatus(),
                    u.getSuspendedReason(), u.isEmailVerified(), u.hasPassword(), u.isOnboarded(), u.getPendingEmail(), u.getCreatedAt(), u.getLastLoginAt());
        }
    }

    public record SessionView(String id, Instant startedAt) {}

    public record AuditView(Long id, Instant at, String actorId, String actorEmail, String action, String targetType, String targetId, String ip, String details) {
        public static AuditView of(AuditEntry a) {
            return new AuditView(a.getId(), a.getAt(), a.getActorId(), a.getActorEmail(), a.getAction(), a.getTargetType(), a.getTargetId(), a.getIp(), a.getDetails());
        }
    }

    public record UserDetail(AdminUser user, List<SessionView> sessions, List<AuditView> activity) {}

    public record Page<T>(List<T> items, int page, int size, long total) {}

    public record DayCount(String day, long count) {}

    public record Stats(
            long users, long newLast7Days, long newLast30Days, long producers, long artists, long listeners, long admins, long suspended,
            List<DayCount> signups) {}

    public record SystemStatus(String database, String redis, String version, String java, long uptimeSeconds, Instant now) {}

    public record UpdateUser(@Size(min = 1, max = 60) String name, @Size(max = 2) Set<Role> roles, Boolean onboarded) {}

    public record Suspend(@Size(max = 300) String reason) {}

    public record SetAdmin(boolean admin) {}
}
