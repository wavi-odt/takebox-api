package com.takebox.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.takebox.api.TestcontainersConfiguration.CapturingMailer;
import com.takebox.api.security.AuthCookies;
import com.takebox.api.settings.AppSettingRepository;
import com.takebox.api.settings.SettingsService;
import com.takebox.api.user.domain.UserRepository;
import jakarta.servlet.http.Cookie;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** O percurso completo das contas e as defesas de segurança, contra MySQL e Redis reais. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(TestcontainersConfiguration.class)
class AuthFlowTest {

    private static final String PW = "noite-na-praia-27";

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired StringRedisTemplate redis;
    @Autowired CapturingMailer mailer;

    @Autowired AppSettingRepository settingsRepo;
    @Autowired SettingsService settings;

    @BeforeEach
    void clean() {
        settingsRepo.deleteAll();
        settings.evict();
        users.deleteAll();
        redis.getConnectionFactory().getConnection().serverCommands().flushAll();
        mailer.sent.clear();
    }

    // ---------- registo e sessão

    @Test
    void signupOpensSessionWithHttpOnlyCookies() throws Exception {
        MockHttpServletResponse res = signup("mara@mail.com", PW).getResponse();
        assertThat(res.getStatus()).isEqualTo(201);
        List<String> setCookies = res.getHeaders("Set-Cookie");
        String access = setCookies.stream().filter(c -> c.startsWith(AuthCookies.ACCESS + "=")).findFirst().orElseThrow();
        String refresh = setCookies.stream().filter(c -> c.startsWith(AuthCookies.REFRESH + "=")).findFirst().orElseThrow();
        assertThat(access).contains("HttpOnly").contains("Secure").contains("SameSite=Lax").contains("Path=/api");
        assertThat(refresh).contains("HttpOnly").contains("Secure").contains("SameSite=Strict").contains("Path=/api/v1/auth");
        // a resposta nunca leva o hash da palavra-passe
        assertThat(res.getContentAsString()).doesNotContain("passwordHash").doesNotContain("argon2");

        mvc.perform(get("/api/v1/me").cookie(cookies(res)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("mara@mail.com"))
                .andExpect(jsonPath("$.hasPassword").value(true))
                .andExpect(jsonPath("$.roles").isEmpty());
        assertThat(mailer.last("mara@mail.com", "verify")).contains("/verify-email?token=");
    }

    @Test
    void emailIsNormalizedAndDuplicatesAreRejected() throws Exception {
        signup("  Mara@Mail.COM ", PW);
        mvc.perform(json(post("/api/v1/auth/signup"), "{\"email\":\"mara@mail.com\",\"password\":\"" + PW + "\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("email_taken"));
    }

    @Test
    void weakPasswordsAreRejected() throws Exception {
        for (String pw : List.of("short", "12345678", "aaaaaaaa", "mara@mail.com")) {
            mvc.perform(json(post("/api/v1/auth/signup"), "{\"email\":\"mara@mail.com\",\"password\":\"" + pw + "\"}"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("weak_password"));
        }
    }

    @Test
    void unknownFieldsAreRejected() throws Exception {
        // não deixa mandar campos que não existem (ex. tentar pôr "roles" no registo)
        mvc.perform(json(post("/api/v1/auth/signup"), "{\"email\":\"a@mail.com\",\"password\":\"" + PW + "\",\"roles\":[\"producer\"]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("invalid_request"));
    }

    // ---------- entrar

    @Test
    void loginWithWrongPasswordOrUnknownEmailGivesTheSameError() throws Exception {
        signup("mara@mail.com", PW);
        mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"mara@mail.com\",\"password\":\"wrong-password\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("invalid_credentials"));
        mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"ninguem@mail.com\",\"password\":\"wrong-password\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("invalid_credentials"));
        mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"mara@mail.com\",\"password\":\"" + PW + "\"}"))
                .andExpect(status().isOk());
    }

    @Test
    void tooManyLoginAttemptsAreBlocked() throws Exception {
        signup("mara@mail.com", PW);
        for (int i = 0; i < 10; i++) {
            mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"mara@mail.com\",\"password\":\"wrong-" + i + "\"}"))
                    .andExpect(status().isUnauthorized());
        }
        // à 11.ª, nem a palavra-passe certa entra: 429 com Retry-After
        mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"mara@mail.com\",\"password\":\"" + PW + "\"}"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.code").value("rate_limited"));
    }

    // ---------- proteções gerais

    @Test
    void privateRoutesNeedASession() throws Exception {
        mvc.perform(get("/api/v1/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("unauthenticated"));
    }

    @Test
    void postsWithoutCsrfTokenAreRefused() throws Exception {
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"mara@mail.com\",\"password\":\"" + PW + "\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("csrf"));
    }

    @Test
    void forgedOrTamperedTokensAreRefused() throws Exception {
        MockHttpServletResponse res = signup("mara@mail.com", PW).getResponse();
        String token = res.getCookie(AuthCookies.ACCESS).getValue();
        String[] parts = token.split("\\.");
        // troca a conta no token sem saber o segredo: a assinatura deixa de bater
        String forgedPayload = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("{\"sub\":\"outra-conta\"}".getBytes());
        String forged = parts[0] + "." + forgedPayload + "." + parts[2];
        // "alg":"none" sem assinatura
        String none = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\"}".getBytes()) + "." + parts[1] + ".";
        for (String bad : List.of(forged, none, "lixo")) {
            mvc.perform(get("/api/v1/me").cookie(new Cookie(AuthCookies.ACCESS, bad))).andExpect(status().isUnauthorized());
        }
    }

    @Test
    void authorizationHeaderIsIgnored() throws Exception {
        MockHttpServletResponse res = signup("mara@mail.com", PW).getResponse();
        String token = res.getCookie(AuthCookies.ACCESS).getValue();
        // o token só vale em cookie (se fosse aceite em cabeçalho, um XSS podia usá-lo noutro sítio)
        mvc.perform(get("/api/v1/me").header("Authorization", "Bearer " + token)).andExpect(status().isUnauthorized());
    }

    @Test
    void securityHeadersAreSent() throws Exception {
        mvc.perform(get("/api/v1/me"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"));
    }

    // ---------- refresh e logout

    @Test
    void refreshRotatesAndReusedTokenEndsTheSession() throws Exception {
        MockHttpServletResponse login = signup("mara@mail.com", PW).getResponse();
        Cookie firstRefresh = login.getCookie(AuthCookies.REFRESH);

        MockHttpServletResponse r1 = mvc.perform(post("/api/v1/auth/refresh").with(csrf()).cookie(firstRefresh))
                .andExpect(status().isNoContent()).andReturn().getResponse();
        Cookie secondRefresh = r1.getCookie(AuthCookies.REFRESH);
        assertThat(secondRefresh.getValue()).isNotEqualTo(firstRefresh.getValue());
        mvc.perform(get("/api/v1/me").cookie(r1.getCookie(AuthCookies.ACCESS))).andExpect(status().isOk());

        // alguém volta a usar o refresh antigo (copiado): a sessão inteira cai
        mvc.perform(post("/api/v1/auth/refresh").with(csrf()).cookie(firstRefresh))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("session_expired"));
        mvc.perform(post("/api/v1/auth/refresh").with(csrf()).cookie(secondRefresh)).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/me").cookie(r1.getCookie(AuthCookies.ACCESS))).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutKillsTheAccessTokenImmediately() throws Exception {
        MockHttpServletResponse login = signup("mara@mail.com", PW).getResponse();
        Cookie access = login.getCookie(AuthCookies.ACCESS);
        mvc.perform(post("/api/v1/auth/logout").with(csrf()).cookie(cookies(login))).andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/me").cookie(access)).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/auth/refresh").with(csrf()).cookie(login.getCookie(AuthCookies.REFRESH))).andExpect(status().isUnauthorized());
    }

    // ---------- código por email

    @Test
    void loginCodeCreatesAListenerAccount() throws Exception {
        mvc.perform(json(post("/api/v1/auth/code"), "{\"email\":\"ouvinte@mail.com\"}")).andExpect(status().isNoContent());
        String code = mailer.last("ouvinte@mail.com", "code");
        assertThat(code).matches("\\d{6}");
        MockHttpServletResponse res = mvc.perform(json(post("/api/v1/auth/code/verify"), "{\"email\":\"ouvinte@mail.com\",\"code\":\"" + code + "\",\"name\":\"Lia\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Lia"))
                .andExpect(jsonPath("$.roles").isEmpty())
                .andExpect(jsonPath("$.onboarded").value(true))
                .andExpect(jsonPath("$.hasPassword").value(false))
                .andReturn().getResponse();
        mvc.perform(get("/api/v1/me").cookie(cookies(res))).andExpect(status().isOk());
        // o código só serve uma vez
        mvc.perform(json(post("/api/v1/auth/code/verify"), "{\"email\":\"ouvinte@mail.com\",\"code\":\"" + code + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("invalid_code"));
    }

    @Test
    void codeDiesAfterFiveWrongAttempts() throws Exception {
        mvc.perform(json(post("/api/v1/auth/code"), "{\"email\":\"ouvinte@mail.com\"}")).andExpect(status().isNoContent());
        String code = mailer.last("ouvinte@mail.com", "code");
        String wrong = code.equals("000000") ? "111111" : "000000";
        for (int i = 0; i < 5; i++) {
            mvc.perform(json(post("/api/v1/auth/code/verify"), "{\"email\":\"ouvinte@mail.com\",\"code\":\"" + wrong + "\"}"))
                    .andExpect(status().isBadRequest());
        }
        mvc.perform(json(post("/api/v1/auth/code/verify"), "{\"email\":\"ouvinte@mail.com\",\"code\":\"" + code + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("invalid_code"));
    }

    @Test
    void codeRequestAnswersTheSameForUnknownEmails() throws Exception {
        signup("mara@mail.com", PW);
        mvc.perform(json(post("/api/v1/auth/code"), "{\"email\":\"mara@mail.com\"}")).andExpect(status().isNoContent());
        mvc.perform(json(post("/api/v1/auth/code"), "{\"email\":\"ninguem@mail.com\"}")).andExpect(status().isNoContent());
        mvc.perform(json(post("/api/v1/auth/password-reset"), "{\"email\":\"ninguem@mail.com\"}")).andExpect(status().isNoContent());
    }

    // ---------- conta

    @Test
    void userCanOnlyChangeAllowedFields() throws Exception {
        MockHttpServletResponse res = signup("mara@mail.com", PW).getResponse();
        mvc.perform(json(patch("/api/v1/me"), "{\"name\":\"Mara Lopes\",\"roles\":[\"artist\"],\"onboarded\":true}").cookie(cookies(res)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Mara Lopes"))
                .andExpect(jsonPath("$.roles[0]").value("artist"));
        mvc.perform(json(patch("/api/v1/me"), "{\"email\":\"outro@mail.com\"}").cookie(cookies(res))).andExpect(status().isBadRequest());
        mvc.perform(json(patch("/api/v1/me"), "{\"roles\":[\"admin\"]}").cookie(cookies(res))).andExpect(status().isBadRequest());
    }

    @Test
    void changingPasswordEndsOtherSessionsButKeepsThisOne() throws Exception {
        MockHttpServletResponse phone = signup("mara@mail.com", PW).getResponse();
        MockHttpServletResponse laptop = mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"mara@mail.com\",\"password\":\"" + PW + "\"}"))
                .andExpect(status().isOk()).andReturn().getResponse();

        MockHttpServletResponse changed = mvc.perform(json(post("/api/v1/me/password"), "{\"currentPassword\":\"" + PW + "\",\"password\":\"sol-di-tardi-5\"}").cookie(cookies(laptop)))
                .andExpect(status().isOk()).andReturn().getResponse();

        mvc.perform(get("/api/v1/me").cookie(phone.getCookie(AuthCookies.ACCESS))).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/me").cookie(laptop.getCookie(AuthCookies.ACCESS))).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/me").cookie(changed.getCookie(AuthCookies.ACCESS))).andExpect(status().isOk());
        assertThat(mailer.last("mara@mail.com", "notice")).contains("palavra-passe");
    }

    @Test
    void changingPasswordNeedsTheCurrentOne() throws Exception {
        MockHttpServletResponse res = signup("mara@mail.com", PW).getResponse();
        mvc.perform(json(post("/api/v1/me/password"), "{\"currentPassword\":\"wrong\",\"password\":\"sol-di-tardi-5\"}").cookie(cookies(res)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("wrong_password"));
    }

    @Test
    void passwordResetEndsAllSessions() throws Exception {
        MockHttpServletResponse res = signup("mara@mail.com", PW).getResponse();
        mvc.perform(json(post("/api/v1/auth/password-reset"), "{\"email\":\"mara@mail.com\"}")).andExpect(status().isNoContent());
        String token = CapturingMailer.token(mailer.last("mara@mail.com", "reset"));

        mvc.perform(json(post("/api/v1/auth/password-reset/confirm"), "{\"token\":\"" + token + "\",\"password\":\"kriol-wave-1\"}"))
                .andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/me").cookie(res.getCookie(AuthCookies.ACCESS))).andExpect(status().isUnauthorized());
        // o link só serve uma vez
        mvc.perform(json(post("/api/v1/auth/password-reset/confirm"), "{\"token\":\"" + token + "\",\"password\":\"kriol-wave-2\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("invalid_token"));
        mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"mara@mail.com\",\"password\":\"kriol-wave-1\"}")).andExpect(status().isOk());
    }

    @Test
    void changingEmailOnlyAppliesAfterConfirmation() throws Exception {
        MockHttpServletResponse res = signup("mara@mail.com", PW).getResponse();
        mvc.perform(json(post("/api/v1/me/email"), "{\"email\":\"mara.lopes@mail.com\",\"password\":\"" + PW + "\"}").cookie(cookies(res)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("mara@mail.com"))
                .andExpect(jsonPath("$.pendingEmail").value("mara.lopes@mail.com"));
        String token = CapturingMailer.token(mailer.last("mara.lopes@mail.com", "change"));
        mvc.perform(json(post("/api/v1/auth/email/confirm"), "{\"token\":\"" + token + "\"}")).andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/me").cookie(cookies(res))).andExpect(jsonPath("$.email").value("mara.lopes@mail.com"));
        assertThat(mailer.last("mara@mail.com", "notice")).contains("mara.lopes@mail.com");
    }

    @Test
    void deletingTheAccountNeedsThePasswordAndEndsEverything() throws Exception {
        MockHttpServletResponse res = signup("mara@mail.com", PW).getResponse();
        mvc.perform(json(delete("/api/v1/me"), "{\"password\":\"wrong\"}").cookie(cookies(res))).andExpect(status().isBadRequest());
        mvc.perform(json(delete("/api/v1/me"), "{\"password\":\"" + PW + "\"}").cookie(cookies(res))).andExpect(status().isNoContent());
        assertThat(users.findByEmail("mara@mail.com")).isEmpty();
        mvc.perform(get("/api/v1/me").cookie(res.getCookie(AuthCookies.ACCESS))).andExpect(status().isUnauthorized());
    }

    // ---------- ajudas

    private MvcResult signup(String email, String password) throws Exception {
        return mvc.perform(json(post("/api/v1/auth/signup"), "{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}")).andReturn();
    }

    private static MockHttpServletRequestBuilder json(MockHttpServletRequestBuilder b, String body) {
        return b.with(csrf()).contentType(MediaType.APPLICATION_JSON).content(body);
    }

    /** Os cookies de sessão que vieram numa resposta (ignora os que foram apagados). */
    private static Cookie[] cookies(MockHttpServletResponse res) {
        return Arrays.stream(res.getCookies())
                .filter(c -> c.getName().startsWith("tb_") && c.getMaxAge() != 0)
                .toArray(Cookie[]::new);
    }
}
