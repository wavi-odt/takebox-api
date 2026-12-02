package com.takebox.api.user.service;

import com.takebox.api.audit.AuditService;
import com.takebox.api.auth.service.EmailTokens;
import com.takebox.api.auth.service.Emails;
import com.takebox.api.auth.service.PasswordPolicy;
import com.takebox.api.auth.service.RateLimiter;
import com.takebox.api.auth.service.Sessions;
import com.takebox.api.common.error.ApiException;
import com.takebox.api.config.AppProperties;
import com.takebox.api.mail.Mailer;
import com.takebox.api.user.domain.User;
import com.takebox.api.user.domain.UserRepository;
import com.takebox.api.user.dto.MeRequests;
import com.takebox.api.user.dto.UserResponse;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * A conta de quem tem sessão: ver, editar, mudar email e palavra-passe, exportar e apagar.
 * Ações sensíveis pedem a palavra-passe; contas sem palavra-passe precisam de ter entrado há pouco.
 */
@Service
public class UserService {

    /** Contas sem palavra-passe: ações sensíveis só até 10 minutos depois de entrar. */
    static final Duration RECENT_LOGIN = Duration.ofMinutes(10);

    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final PasswordPolicy policy;
    private final Sessions sessions;
    private final EmailTokens emailTokens;
    private final RateLimiter limiter;
    private final Mailer mailer;
    private final AppProperties props;
    private final Clock clock;
    private final AuditService audit;

    public UserService(UserRepository users, PasswordEncoder passwords, PasswordPolicy policy, Sessions sessions, EmailTokens emailTokens,
            RateLimiter limiter, Mailer mailer, AppProperties props, Clock clock, AuditService audit) {
        this.audit = audit;
        this.users = users;
        this.passwords = passwords;
        this.policy = policy;
        this.sessions = sessions;
        this.emailTokens = emailTokens;
        this.limiter = limiter;
        this.mailer = mailer;
        this.props = props;
        this.clock = clock;
    }

    /** Quem está a fazer o pedido (do token de acesso). */
    public record Caller(String userId, String sessionId, long authTime) {}

    @Transactional(readOnly = true)
    public UserResponse me(Caller c) {
        return UserResponse.of(load(c));
    }

    @Transactional
    public UserResponse update(Caller c, MeRequests.Update req) {
        User u = load(c);
        Instant now = clock.instant();
        if (req.name() != null) {
            String n = req.name().replaceAll("\\p{Cntrl}", "").strip();
            if (n.isEmpty()) throw ApiException.badRequest("invalid_request");
            u.setName(n, now);
        }
        if (req.roles() != null) {
            if (req.roles().contains(null)) throw ApiException.badRequest("invalid_request");
            u.setRoles(req.roles(), now);
        }
        if (req.onboarded() != null) u.setOnboarded(req.onboarded(), now);
        return UserResponse.of(u);
    }

    /**
     * Muda a palavra-passe (ou define a primeira). Termina todas as outras sessões e abre uma nova
     * neste browser, para quem a mudou continuar com sessão.
     */
    @Transactional
    public UserResponse changePassword(Caller c, MeRequests.ChangePassword req, HttpServletResponse res) {
        limiter.hit("password-user", c.userId(), 10, Duration.ofHours(1));
        User u = load(c);
        confirmIdentity(c, u, req.currentPassword());
        policy.check(req.password(), u.getEmail());
        u.setPasswordHash(passwords.encode(req.password()), clock.instant());
        sessions.closeAll(u.getId());
        sessions.open(u, res);
        audit.record(new AuditService.Actor(u.getId(), u.getEmail(), null), "account.password_changed", "user", u.getId(), null);
        mailer.securityNotice(u.getEmail(), "A palavra-passe da tua conta Takebox mudou.");
        return UserResponse.of(u);
    }

    /** Pede a mudança de email: só muda depois de confirmado no email novo. */
    @Transactional
    public UserResponse changeEmail(Caller c, MeRequests.ChangeEmail req) {
        limiter.hit("email-user", c.userId(), 5, Duration.ofHours(1));
        User u = load(c);
        confirmIdentity(c, u, req.password());
        String next = Emails.normalize(req.email());
        if (next.equals(u.getEmail())) throw ApiException.badRequest("invalid_email");
        if (users.existsByEmail(next)) throw ApiException.conflict("email_taken");
        u.setPendingEmail(next, clock.instant());
        String token = emailTokens.create(EmailTokens.Purpose.CHANGE_EMAIL, u.getId(), next);
        mailer.confirmNewEmail(next, props.frontendUrl() + "/confirm-email?token=" + URLEncoder.encode(token, StandardCharsets.UTF_8));
        return UserResponse.of(u);
    }

    /** Os dados da conta em JSON (RGPD, art. 20.º). Por agora só a conta; os projetos entram quando existirem. */
    @Transactional(readOnly = true)
    public Map<String, Object> export(Caller c) {
        User u = load(c);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("exportedAt", clock.instant().toString());
        out.put("account", UserResponse.of(u));
        out.put("emailVerified", u.isEmailVerified());
        out.put("createdAt", u.getCreatedAt().toString());
        out.put("updatedAt", u.getUpdatedAt().toString());
        return out;
    }

    /** Apaga a conta e termina todas as sessões. */
    @Transactional
    public void delete(Caller c, MeRequests.Delete req, HttpServletResponse res) {
        limiter.hit("delete-user", c.userId(), 5, Duration.ofHours(1));
        User u = load(c);
        confirmIdentity(c, u, req == null ? null : req.password());
        users.delete(u);
        sessions.closeAll(u.getId());
        audit.record(new AuditService.Actor(u.getId(), u.getEmail(), null), "account.deleted", "user", u.getId(), "pela própria pessoa");
        sessions.clearCookies(res);
    }

    /** Palavra-passe certa; ou, para contas sem palavra-passe, login há menos de 10 minutos. */
    private void confirmIdentity(Caller c, User u, String password) {
        if (u.hasPassword()) {
            if (password == null || !passwords.matches(password, u.getPasswordHash())) throw ApiException.badRequest("wrong_password");
        } else if (clock.instant().getEpochSecond() - c.authTime() > RECENT_LOGIN.toSeconds()) {
            throw ApiException.forbidden("reauth_required");
        }
    }

    private User load(Caller c) {
        // a conta pode ter sido apagada noutro browser
        return users.findById(c.userId()).orElseThrow(() -> ApiException.unauthorized("unauthenticated"));
    }
}
