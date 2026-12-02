package com.takebox.api.user.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Set;
import java.util.UUID;

/** Uma conta. As regras de negócio vivem nos serviços; aqui só há estado e pequenas operações. */
@Entity
@Table(name = "users")
public class User {

    @Id
    @Column(length = 36)
    private String id;

    @Column(nullable = false, unique = true, length = 254)
    private String email;

    @Column(name = "password_hash")
    private String passwordHash;

    @Column(nullable = false, length = 60)
    private String name;

    @Convert(converter = RolesConverter.class)
    @Column(nullable = false, length = 64)
    private Set<Role> roles = EnumSet.noneOf(Role.class);

    @Column(nullable = false)
    private boolean onboarded;

    @Column(name = "email_verified", nullable = false)
    private boolean emailVerified;

    @Column(name = "pending_email", length = 254)
    private String pendingEmail;

    @Column(nullable = false)
    private boolean admin;

    @Column(nullable = false, length = 16)
    private UserStatus status = UserStatus.ACTIVE;

    @Column(name = "suspended_reason", length = 300)
    private String suspendedReason;

    @Column(name = "last_login_at")
    private Instant lastLoginAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    private long version;

    protected User() {}

    public User(String email, String name, Instant now) {
        this.id = UUID.randomUUID().toString();
        this.email = email;
        this.name = name;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public String getId() { return id; }
    public String getEmail() { return email; }
    public String getPasswordHash() { return passwordHash; }
    public boolean hasPassword() { return passwordHash != null; }
    public String getName() { return name; }
    public Set<Role> getRoles() { return roles.isEmpty() ? EnumSet.noneOf(Role.class) : EnumSet.copyOf(roles); }
    public boolean isOnboarded() { return onboarded; }
    public boolean isEmailVerified() { return emailVerified; }
    public String getPendingEmail() { return pendingEmail; }
    public boolean isAdmin() { return admin; }
    public UserStatus getStatus() { return status; }
    public boolean isSuspended() { return status == UserStatus.SUSPENDED; }
    public String getSuspendedReason() { return suspendedReason; }
    public Instant getLastLoginAt() { return lastLoginAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }

    public void setPasswordHash(String hash, Instant now) { this.passwordHash = hash; touch(now); }
    public void setName(String name, Instant now) { this.name = name; touch(now); }
    public void setRoles(Set<Role> roles, Instant now) { this.roles = roles.isEmpty() ? EnumSet.noneOf(Role.class) : EnumSet.copyOf(roles); touch(now); }
    public void setOnboarded(boolean onboarded, Instant now) { this.onboarded = onboarded; touch(now); }
    public void markEmailVerified(Instant now) { this.emailVerified = true; touch(now); }
    public void setPendingEmail(String email, Instant now) { this.pendingEmail = email; touch(now); }
    public void setAdmin(boolean admin, Instant now) { this.admin = admin; touch(now); }
    public void markLogin(Instant now) { this.lastLoginAt = now; }

    public void suspend(String reason, Instant now) {
        this.status = UserStatus.SUSPENDED;
        this.suspendedReason = reason;
        touch(now);
    }

    public void reactivate(Instant now) {
        this.status = UserStatus.ACTIVE;
        this.suspendedReason = null;
        touch(now);
    }

    /** Confirma o email pendente: passa a ser o email da conta. */
    public void applyEmail(String email, Instant now) {
        this.email = email;
        this.pendingEmail = null;
        this.emailVerified = true;
        touch(now);
    }

    private void touch(Instant now) { this.updatedAt = now; }
}
