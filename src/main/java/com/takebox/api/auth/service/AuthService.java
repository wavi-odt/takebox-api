package com.takebox.api.auth.service;

import com.takebox.api.auth.dto.AuthRequests;
import com.takebox.api.audit.AuditService;
import com.takebox.api.common.error.ApiException;
import com.takebox.api.settings.SettingsService;
import com.takebox.api.config.AppProperties;
import com.takebox.api.mail.Mailer;
import com.takebox.api.user.domain.User;
import com.takebox.api.user.domain.UserRepository;
import com.takebox.api.user.dto.UserResponse;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Entrar, criar conta, códigos por email, renovar e terminar sessão, repor a palavra-passe.
 * Respostas iguais para contas que existem e que não existem sempre que dá (não revelar quem tem conta).
 */
@Service
public class AuthService {

    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final PasswordPolicy policy;
    private final Sessions sessions;
    private final LoginCodes codes;
    private final EmailTokens emailTokens;
    private final RateLimiter limiter;
    private final Mailer mailer;
    private final JwtDecoder jwtDecoder;
    private final AppProperties props;
    private final Clock clock;
    private final SettingsService settings;
    private final AuditService audit;
    /** Hash feito no arranque, para gastar o mesmo tempo quando a conta não existe. */
    private final String dummyHash;

    public AuthService(UserRepository users, PasswordEncoder passwords, PasswordPolicy policy, Sessions sessions, LoginCodes codes,
            EmailTokens emailTokens, RateLimiter limiter, Mailer mailer, JwtDecoder jwtDecoder, AppProperties props, Clock clock,
            SettingsService settings, AuditService audit) {
        this.settings = settings;
        this.audit = audit;
        this.users = users;
        this.passwords = passwords;
        this.policy = policy;
        this.sessions = sessions;
        this.codes = codes;
        this.emailTokens = emailTokens;
        this.limiter = limiter;
        this.mailer = mailer;
        this.jwtDecoder = jwtDecoder;
        this.props = props;
        this.clock = clock;
        this.dummyHash = passwords.encode("takebox-timing-equalizer");
    }

    @Transactional
    public UserResponse signup(AuthRequests.Signup req, String ip, HttpServletResponse res) {
        limiter.hit("signup-ip", ip, 10, Duration.ofHours(1));
        if (!settings.get().signupsOpen()) throw ApiException.forbidden("signups_closed");
        String email = Emails.normalize(req.email());
        policy.check(req.password(), email);
        if (users.existsByEmail(email)) throw ApiException.conflict("email_taken");
        Instant now = clock.instant();
        User u = new User(email, defaultName(email), now);
        u.setPasswordHash(passwords.encode(req.password()), now);
        try {
            users.saveAndFlush(u);
        } catch (DataIntegrityViolationException e) {
            // dois registos ao mesmo tempo com o mesmo email
            throw ApiException.conflict("email_taken");
        }
        mailer.verifyEmail(email, link("/verify-email", emailTokens.create(EmailTokens.Purpose.VERIFY_EMAIL, u.getId(), null)));
        sessions.open(u, res);
        return UserResponse.of(u);
    }

    @Transactional
    public UserResponse login(AuthRequests.Login req, String ip, HttpServletResponse res) {
        limiter.hit("login-ip", ip, 30, Duration.ofMinutes(15));
        String email = Emails.normalize(req.email());
        limiter.hit("login-email", email, 10, Duration.ofMinutes(15));
        Optional<User> found = users.findByEmail(email);
        boolean ok;
        if (found.isPresent() && found.get().hasPassword()) {
            ok = passwords.matches(req.password(), found.get().getPasswordHash());
        } else {
            // mesmo trabalho que uma conta real, para o tempo de resposta não dizer se o email existe
            passwords.matches(req.password(), dummyHash);
            ok = false;
        }
        if (!ok) throw ApiException.unauthorized("invalid_credentials");
        User u = found.get();
        // só depois da palavra-passe certa: não revela a quem não a sabe que a conta existe
        if (u.isSuspended()) throw ApiException.forbidden("account_suspended");
        limiter.reset("login-email", email);
        // parâmetros do Argon2 subiram desde que este hash foi feito: atualiza-o
        if (passwords.upgradeEncoding(u.getPasswordHash())) u.setPasswordHash(passwords.encode(req.password()), clock.instant());
        sessions.open(u, res);
        return UserResponse.of(u);
    }

    /** Envia um código para entrar (ou criar conta). Responde sempre igual. */
    public void requestCode(AuthRequests.RequestCode req, String ip) {
        limiter.hit("code-ip", ip, 20, Duration.ofHours(1));
        String email = Emails.normalize(req.email());
        limiter.hit("code-email", email, 6, Duration.ofHours(1));
        codes.create(email).ifPresent(code -> mailer.loginCode(email, code));
    }

    /** Confere o código; sem conta com esse email, cria uma de quem só ouve (sem papéis). */
    @Transactional
    public UserResponse verifyCode(AuthRequests.VerifyCode req, String ip, HttpServletResponse res) {
        limiter.hit("verify-ip", ip, 30, Duration.ofMinutes(15));
        String email = Emails.normalize(req.email());
        if (!codes.verify(email, req.code().trim())) throw ApiException.badRequest("invalid_code");
        Instant now = clock.instant();
        Optional<User> existing = users.findByEmail(email);
        if (existing.isEmpty() && !settings.get().signupsOpen()) throw ApiException.forbidden("signups_closed");
        if (existing.isPresent() && existing.get().isSuspended()) throw ApiException.forbidden("account_suspended");
        User u = existing.orElseGet(() -> {
            User n = new User(email, cleanName(req.name(), email), now);
            n.setOnboarded(true, now);
            return users.save(n);
        });
        // o código chegou ao email: o email está confirmado
        if (!u.isEmailVerified()) u.markEmailVerified(now);
        sessions.open(u, res);
        return UserResponse.of(u);
    }

    /** Troca o refresh por um par novo; se já não vale, apaga os cookies e responde 401. */
    public void refresh(String refreshToken, String ip, HttpServletResponse res) {
        limiter.hit("refresh-ip", ip, 120, Duration.ofMinutes(1));
        if (refreshToken == null || refreshToken.length() > 100 || !sessions.renew(refreshToken, res)) {
            sessions.clearCookies(res);
            throw ApiException.unauthorized("session_expired");
        }
    }

    /** Termina a sessão deste browser. Funciona mesmo com tokens expirados ou inválidos. */
    public void logout(String refreshToken, String accessToken, HttpServletResponse res) {
        String jti = null;
        Instant exp = null;
        if (accessToken != null) {
            try {
                Jwt jwt = jwtDecoder.decode(accessToken);
                jti = jwt.getId();
                exp = jwt.getExpiresAt();
            } catch (JwtException e) {
                // expirado ou já revogado: não há nada a revogar
            }
        }
        sessions.close(refreshToken, jti, exp, res);
    }

    /** Envia o link para repor a palavra-passe, se a conta existir. Responde sempre igual. */
    public void requestPasswordReset(AuthRequests.RequestPasswordReset req, String ip) {
        limiter.hit("reset-ip", ip, 20, Duration.ofHours(1));
        String email = Emails.normalize(req.email());
        limiter.hit("reset-email", email, 3, Duration.ofHours(1));
        users.findByEmail(email).ifPresent(u ->
                mailer.passwordReset(email, link("/reset-password", emailTokens.create(EmailTokens.Purpose.RESET_PASSWORD, u.getId(), null))));
    }

    /** Define a palavra-passe nova e termina todas as sessões (quem tinha a conta aberta tem de voltar a entrar). */
    @Transactional
    public void confirmPasswordReset(AuthRequests.ConfirmPasswordReset req, String ip) {
        limiter.hit("reset-confirm-ip", ip, 20, Duration.ofMinutes(15));
        EmailTokens.Claim claim = emailTokens.consume(EmailTokens.Purpose.RESET_PASSWORD, req.token())
                .orElseThrow(() -> ApiException.badRequest("invalid_token"));
        User u = users.findById(claim.userId()).orElseThrow(() -> ApiException.badRequest("invalid_token"));
        policy.check(req.password(), u.getEmail());
        Instant now = clock.instant();
        u.setPasswordHash(passwords.encode(req.password()), now);
        // quem recebeu o link no email provou que é dono do email
        if (!u.isEmailVerified()) u.markEmailVerified(now);
        sessions.closeAll(u.getId());
        audit.record(new AuditService.Actor(u.getId(), u.getEmail(), ip), "account.password_reset", "user", u.getId(), null);
        mailer.securityNotice(u.getEmail(), "A palavra-passe da tua conta Takebox foi reposta.");
    }

    @Transactional
    public void verifyEmail(AuthRequests.EmailToken req) {
        EmailTokens.Claim claim = emailTokens.consume(EmailTokens.Purpose.VERIFY_EMAIL, req.token())
                .orElseThrow(() -> ApiException.badRequest("invalid_token"));
        users.findById(claim.userId()).ifPresent(u -> u.markEmailVerified(clock.instant()));
    }

    /** Confirma a mudança de email (o link foi para o email novo). */
    @Transactional
    public void confirmEmailChange(AuthRequests.EmailToken req) {
        EmailTokens.Claim claim = emailTokens.consume(EmailTokens.Purpose.CHANGE_EMAIL, req.token())
                .orElseThrow(() -> ApiException.badRequest("invalid_token"));
        User u = users.findById(claim.userId()).orElseThrow(() -> ApiException.badRequest("invalid_token"));
        String next = claim.payload();
        if (next == null || !next.equals(u.getPendingEmail())) throw ApiException.badRequest("invalid_token");
        if (users.existsByEmail(next)) throw ApiException.conflict("email_taken");
        String old = u.getEmail();
        u.applyEmail(next, clock.instant());
        audit.record(new AuditService.Actor(u.getId(), next, null), "account.email_changed", "user", u.getId(), "de " + old);
        mailer.securityNotice(old, "O email da tua conta Takebox mudou para " + next + ".");
    }

    private String link(String path, String token) {
        return props.frontendUrl() + path + "?token=" + URLEncoder.encode(token, StandardCharsets.UTF_8);
    }

    static String defaultName(String email) {
        String local = email.split("@", 2)[0];
        return local.length() > 60 ? local.substring(0, 60) : local;
    }

    /** Nome escrito pela pessoa: sem caracteres de controlo e com tamanho limitado. */
    static String cleanName(String name, String email) {
        if (name == null) return defaultName(email);
        String n = name.replaceAll("\\p{Cntrl}", "").strip();
        if (n.isEmpty()) return defaultName(email);
        return n.length() > 60 ? n.substring(0, 60) : n;
    }
}
