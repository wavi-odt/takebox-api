package com.takebox.api.admin.service;

import com.takebox.api.audit.AuditService;
import com.takebox.api.auth.service.Emails;
import com.takebox.api.auth.service.PasswordPolicy;
import com.takebox.api.common.error.ApiException;
import com.takebox.api.user.domain.User;
import com.takebox.api.user.domain.UserRepository;
import java.time.Clock;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Cria a conta de admin no arranque a partir de ADMIN_EMAIL e ADMIN_PASSWORD (nunca há credenciais no código).
 * Se a conta já existe, só garante que é admin; a palavra-passe dela não muda.
 * Sem as duas variáveis, não faz nada. Depois de criada, podes tirar ADMIN_PASSWORD do ambiente.
 */
@Component
public class AdminSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminSeeder.class);

    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final PasswordPolicy policy;
    private final AuditService audit;
    private final Clock clock;
    private final String email;
    private final String password;

    public AdminSeeder(UserRepository users, PasswordEncoder passwords, PasswordPolicy policy, AuditService audit, Clock clock,
            @Value("${takebox.admin.email:}") String email, @Value("${takebox.admin.password:}") String password) {
        this.users = users;
        this.passwords = passwords;
        this.policy = policy;
        this.audit = audit;
        this.clock = clock;
        this.email = email;
        this.password = password;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (email == null || email.isBlank()) return;
        String e = Emails.normalize(email);
        Instant now = clock.instant();
        User existing = users.findByEmail(e).orElse(null);
        if (existing != null) {
            if (!existing.isAdmin()) {
                existing.setAdmin(true, now);
                audit.record(AuditService.Actor.SYSTEM, "admin.seeded", "user", existing.getId(), "conta existente passou a admin");
                log.info("A conta {} passou a admin (ADMIN_EMAIL).", e);
            }
            return;
        }
        if (password == null || password.isBlank()) {
            log.warn("ADMIN_EMAIL definido mas sem ADMIN_PASSWORD: a conta de admin não foi criada.");
            return;
        }
        try {
            policy.check(password, e);
        } catch (ApiException ex) {
            throw new IllegalStateException("ADMIN_PASSWORD é fraca (mínimo 8 caracteres, não pode ser comum nem o email).");
        }
        User admin = new User(e, "Admin", now);
        admin.setPasswordHash(passwords.encode(password), now);
        admin.setAdmin(true, now);
        admin.setOnboarded(true, now);
        admin.markEmailVerified(now);
        users.save(admin);
        audit.record(AuditService.Actor.SYSTEM, "admin.seeded", "user", admin.getId(), "conta de admin criada no arranque");
        log.info("Conta de admin criada: {}", e);
    }
}
