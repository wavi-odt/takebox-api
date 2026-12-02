package com.takebox.api.admin.service;

import com.takebox.api.admin.dto.AdminDtos;
import com.takebox.api.admin.dto.AdminDtos.AdminUser;
import com.takebox.api.admin.dto.AdminDtos.AuditView;
import com.takebox.api.audit.AuditRepository;
import com.takebox.api.audit.AuditService;
import com.takebox.api.audit.AuditService.Actor;
import com.takebox.api.auth.service.EmailTokens;
import com.takebox.api.auth.service.RefreshTokens;
import com.takebox.api.auth.service.Sessions;
import com.takebox.api.common.error.ApiException;
import com.takebox.api.config.AppProperties;
import com.takebox.api.mail.Mailer;
import com.takebox.api.settings.AppSettings;
import com.takebox.api.settings.SettingsService;
import com.takebox.api.user.domain.User;
import com.takebox.api.user.domain.UserRepository;
import com.takebox.api.user.domain.UserStatus;
import java.lang.management.ManagementFactory;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import javax.sql.DataSource;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Tudo o que o admin pode fazer. Cada pedido confirma na base de dados que quem pede continua a ser
 * admin e não está suspenso (o token pode ter até 15 minutos). Cada alteração fica no registo de ações.
 * Um admin não se pode suspender, apagar nem tirar o próprio acesso de admin (para não ficar sem ninguém).
 */
@Service
public class AdminService {

    private static final int MAX_PAGE = 100;

    private final UserRepository users;
    private final AuditRepository auditRepo;
    private final AuditService audit;
    private final RefreshTokens refresh;
    private final Sessions sessions;
    private final EmailTokens emailTokens;
    private final Mailer mailer;
    private final SettingsService settings;
    private final AppProperties props;
    private final DataSource dataSource;
    private final StringRedisTemplate redis;
    private final Clock clock;

    public AdminService(UserRepository users, AuditRepository auditRepo, AuditService audit, RefreshTokens refresh, Sessions sessions,
            EmailTokens emailTokens, Mailer mailer, SettingsService settings, AppProperties props, DataSource dataSource,
            StringRedisTemplate redis, Clock clock) {
        this.users = users;
        this.auditRepo = auditRepo;
        this.audit = audit;
        this.refresh = refresh;
        this.sessions = sessions;
        this.emailTokens = emailTokens;
        this.mailer = mailer;
        this.settings = settings;
        this.props = props;
        this.dataSource = dataSource;
        this.redis = redis;
        this.clock = clock;
    }

    /** Quem pede: id do token e IP. */
    public record Caller(String userId, String ip) {}

    // ---------- leitura

    @Transactional(readOnly = true)
    public AdminDtos.Stats stats(Caller c) {
        requireAdmin(c);
        Instant now = clock.instant();
        Instant from = now.minus(29, ChronoUnit.DAYS).truncatedTo(ChronoUnit.DAYS);
        List<AdminDtos.DayCount> days = users.signupsPerDay(from).stream()
                .map(r -> new AdminDtos.DayCount(String.valueOf(r[0]), ((Number) r[1]).longValue()))
                .toList();
        return new AdminDtos.Stats(
                users.count(),
                users.countByCreatedAtAfter(now.minus(7, ChronoUnit.DAYS)),
                users.countByCreatedAtAfter(now.minus(30, ChronoUnit.DAYS)),
                users.countWithRole("producer"),
                users.countWithRole("artist"),
                users.countListeners(),
                users.countByAdminTrue(),
                users.countByStatus(UserStatus.SUSPENDED),
                days);
    }

    @Transactional(readOnly = true)
    public AdminDtos.Page<AdminUser> users(Caller c, String q, String role, String status, int page, int size) {
        requireAdmin(c);
        String like = q == null || q.isBlank() ? null : "%" + q.strip().toLowerCase(Locale.ROOT).replace("%", "").replace("_", "\\_") + "%";
        String r = role == null || role.isBlank() ? null : role.toLowerCase(Locale.ROOT);
        if (r != null && !List.of("producer", "artist", "listener", "admin").contains(r)) throw ApiException.badRequest("invalid_request");
        String s = status == null || status.isBlank() ? null : status.toLowerCase(Locale.ROOT);
        if (s != null && !List.of("active", "suspended").contains(s)) throw ApiException.badRequest("invalid_request");
        int sz = Math.min(Math.max(size, 1), MAX_PAGE);
        var result = users.search(like, s, r, PageRequest.of(Math.max(page, 0), sz, Sort.by(Sort.Direction.DESC, "created_at")));
        return new AdminDtos.Page<>(result.getContent().stream().map(AdminUser::of).toList(), result.getNumber(), sz, result.getTotalElements());
    }

    @Transactional(readOnly = true)
    public AdminDtos.UserDetail user(Caller c, String id) {
        requireAdmin(c);
        User u = find(id);
        List<AdminDtos.SessionView> open = refresh.list(u.getId()).stream()
                .map(x -> new AdminDtos.SessionView(x.id(), Instant.ofEpochSecond(x.authTime())))
                .toList();
        List<AuditView> activity = auditRepo.search(null, u.getId(), PageRequest.of(0, 20, Sort.by(Sort.Direction.DESC, "at")))
                .map(AuditView::of).getContent();
        return new AdminDtos.UserDetail(AdminUser.of(u), open, activity);
    }

    @Transactional(readOnly = true)
    public AdminDtos.Page<AuditView> audit(Caller c, String action, String target, int page, int size) {
        requireAdmin(c);
        int sz = Math.min(Math.max(size, 1), MAX_PAGE);
        String a = action == null || action.isBlank() ? null : action.strip() + "%";
        String t = target == null || target.isBlank() ? null : target.strip();
        var result = auditRepo.search(a, t, PageRequest.of(Math.max(page, 0), sz, Sort.by(Sort.Direction.DESC, "at")));
        return new AdminDtos.Page<>(result.getContent().stream().map(AuditView::of).toList(), result.getNumber(), sz, result.getTotalElements());
    }

    public AdminDtos.SystemStatus system(Caller c) {
        requireAdminNoTx(c);
        String db;
        try (var conn = dataSource.getConnection()) {
            db = conn.isValid(2) ? "up" : "down";
        } catch (Exception e) {
            db = "down";
        }
        String rd;
        try {
            rd = "PONG".equalsIgnoreCase(redis.execute((org.springframework.data.redis.core.RedisCallback<String>) conn -> conn.ping())) ? "up" : "down";
        } catch (Exception e) {
            rd = "down";
        }
        String version = AdminService.class.getPackage().getImplementationVersion();
        long uptime = ManagementFactory.getRuntimeMXBean().getUptime() / 1000;
        return new AdminDtos.SystemStatus(db, rd, version == null ? "dev" : version, System.getProperty("java.version"), uptime, clock.instant());
    }

    @Transactional(readOnly = true)
    public AppSettings settings(Caller c) {
        requireAdmin(c);
        return settings.get();
    }

    // ---------- alterações (todas registadas)

    @Transactional
    public AppSettings saveSettings(Caller c, AppSettings next) {
        User me = requireAdmin(c);
        AppSettings before = settings.get();
        AppSettings saved = settings.save(next);
        audit.record(actor(me, c), "admin.settings", "settings", null,
                "aviso: " + (saved.announcement().isEmpty() ? "-" : "\"" + saved.announcement() + "\"")
                        + ", registos " + (saved.signupsOpen() ? "abertos" : "fechados")
                        + ", manutenção " + (saved.maintenance() ? "ligada" : "desligada")
                        + (before.maintenance() != saved.maintenance() ? " (mudou)" : ""));
        return saved;
    }

    @Transactional
    public AdminUser update(Caller c, String id, AdminDtos.UpdateUser req) {
        User me = requireAdmin(c);
        User u = find(id);
        Instant now = clock.instant();
        StringBuilder what = new StringBuilder();
        if (req.name() != null) {
            String n = req.name().replaceAll("\\p{Cntrl}", "").strip();
            if (n.isEmpty()) throw ApiException.badRequest("invalid_request");
            what.append("nome: ").append(u.getName()).append(" → ").append(n).append("; ");
            u.setName(n, now);
        }
        if (req.roles() != null) {
            if (req.roles().contains(null)) throw ApiException.badRequest("invalid_request");
            what.append("papéis: ").append(u.getRoles()).append(" → ").append(req.roles()).append("; ");
            u.setRoles(req.roles(), now);
        }
        if (req.onboarded() != null) u.setOnboarded(req.onboarded(), now);
        audit.record(actor(me, c), "admin.user.update", "user", u.getId(), what.toString().strip());
        return AdminUser.of(u);
    }

    @Transactional
    public AdminUser suspend(Caller c, String id, String reason) {
        User me = requireAdmin(c);
        User u = find(id);
        if (u.getId().equals(me.getId())) throw ApiException.badRequest("cannot_target_self");
        String r = reason == null ? null : reason.replaceAll("\\p{Cntrl}", " ").strip();
        u.suspend(r == null || r.isEmpty() ? null : r, clock.instant());
        sessions.closeAll(u.getId());
        audit.record(actor(me, c), "admin.user.suspend", "user", u.getId(), r);
        return AdminUser.of(u);
    }

    @Transactional
    public AdminUser reactivate(Caller c, String id) {
        User me = requireAdmin(c);
        User u = find(id);
        u.reactivate(clock.instant());
        audit.record(actor(me, c), "admin.user.reactivate", "user", u.getId(), null);
        return AdminUser.of(u);
    }

    @Transactional
    public AdminUser setAdmin(Caller c, String id, boolean admin) {
        User me = requireAdmin(c);
        User u = find(id);
        if (u.getId().equals(me.getId()) && !admin) throw ApiException.badRequest("cannot_target_self");
        u.setAdmin(admin, clock.instant());
        // as sessões dela recebem o novo estado no próximo login (o "adm" vem no token)
        sessions.closeAll(u.getId());
        audit.record(actor(me, c), admin ? "admin.user.grant_admin" : "admin.user.revoke_admin", "user", u.getId(), null);
        return AdminUser.of(u);
    }

    @Transactional
    public void endSessions(Caller c, String id) {
        User me = requireAdmin(c);
        User u = find(id);
        sessions.closeAll(u.getId());
        audit.record(actor(me, c), "admin.user.logout_all", "user", u.getId(), null);
    }

    @Transactional
    public void endSession(Caller c, String id, String sessionId) {
        User me = requireAdmin(c);
        User u = find(id);
        refresh.endSession(u.getId(), sessionId);
        audit.record(actor(me, c), "admin.user.logout_session", "user", u.getId(), sessionId);
    }

    @Transactional
    public void sendPasswordReset(Caller c, String id) {
        User me = requireAdmin(c);
        User u = find(id);
        String token = emailTokens.create(EmailTokens.Purpose.RESET_PASSWORD, u.getId(), null);
        mailer.passwordReset(u.getEmail(), props.frontendUrl() + "/reset-password?token=" + URLEncoder.encode(token, StandardCharsets.UTF_8));
        audit.record(actor(me, c), "admin.user.send_password_reset", "user", u.getId(), null);
    }

    @Transactional
    public AdminUser markEmailVerified(Caller c, String id) {
        User me = requireAdmin(c);
        User u = find(id);
        u.markEmailVerified(clock.instant());
        audit.record(actor(me, c), "admin.user.verify_email", "user", u.getId(), null);
        return AdminUser.of(u);
    }

    @Transactional
    public void delete(Caller c, String id) {
        User me = requireAdmin(c);
        User u = find(id);
        if (u.getId().equals(me.getId())) throw ApiException.badRequest("cannot_target_self");
        users.delete(u);
        sessions.closeAll(u.getId());
        audit.record(actor(me, c), "admin.user.delete", "user", u.getId(), u.getEmail());
    }

    // ---------- ajudas

    /** A conta continua admin e ativa? (o token sozinho não chega: pode ter sido revogado há minutos) */
    private User requireAdmin(Caller c) {
        User me = users.findById(c.userId()).orElseThrow(() -> ApiException.unauthorized("unauthenticated"));
        if (!me.isAdmin() || me.isSuspended()) throw ApiException.forbidden("forbidden");
        return me;
    }

    private void requireAdminNoTx(Caller c) {
        requireAdmin(c);
    }

    private User find(String id) {
        if (id == null || id.length() > 36) throw ApiException.notFound();
        return users.findById(id).orElseThrow(ApiException::notFound);
    }

    private static Actor actor(User me, Caller c) {
        return new Actor(me.getId(), me.getEmail(), c.ip());
    }
}
