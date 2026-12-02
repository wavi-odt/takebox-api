package com.takebox.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.takebox.api.admin.service.AdminSeeder;
import com.takebox.api.audit.AuditRepository;
import com.takebox.api.settings.AppSettingRepository;
import com.takebox.api.settings.SettingsService;
import com.takebox.api.user.domain.User;
import com.takebox.api.user.domain.UserRepository;
import jakarta.servlet.http.Cookie;
import java.util.Arrays;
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
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** A área de admin: só para admins, cada ação registada, e os controlos (suspender, definições) a funcionar. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(TestcontainersConfiguration.class)
class AdminTest {

    private static final String ADMIN = "admin@takebox.test";
    private static final String ADMIN_PW = "admin-test-password-1";
    private static final String PW = "noite-na-praia-27";

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired AuditRepository audit;
    @Autowired AppSettingRepository settingsRepo;
    @Autowired SettingsService settings;
    @Autowired StringRedisTemplate redis;
    @Autowired AdminSeeder seeder;

    @BeforeEach
    void clean() throws Exception {
        settingsRepo.deleteAll();
        settings.evict();
        users.deleteAll();
        audit.deleteAll();
        redis.getConnectionFactory().getConnection().serverCommands().flushAll();
        seeder.run(null);
    }

    @Test
    void seederCreatesTheAdminOnce() throws Exception {
        User a = users.findByEmail(ADMIN).orElseThrow();
        assertThat(a.isAdmin()).isTrue();
        seeder.run(null);
        assertThat(users.count()).isEqualTo(1);
        mvc.perform(get("/api/v1/me").cookie(login(ADMIN, ADMIN_PW))).andExpect(jsonPath("$.admin").value(true));
    }

    @Test
    void onlyAdminsGetIn() throws Exception {
        Cookie[] user = signup("mara@mail.com");
        mvc.perform(get("/api/v1/admin/stats").cookie(user)).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/admin/stats")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/admin/stats").cookie(login(ADMIN, ADMIN_PW)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.users").value(2))
                .andExpect(jsonPath("$.admins").value(1));
    }

    @Test
    void revokedAdminLosesAccessEvenWithAValidToken() throws Exception {
        Cookie[] admin = login(ADMIN, ADMIN_PW);
        User a = users.findByEmail(ADMIN).orElseThrow();
        a.setAdmin(false, a.getUpdatedAt());
        users.saveAndFlush(a);
        // o token ainda diz "adm": true, mas a base de dados manda
        mvc.perform(get("/api/v1/admin/stats").cookie(admin)).andExpect(status().isForbidden());
    }

    @Test
    void listAndSearchUsers() throws Exception {
        signup("mara@mail.com");
        signup("djon@mail.com");
        Cookie[] admin = login(ADMIN, ADMIN_PW);
        mvc.perform(get("/api/v1/admin/users").param("q", "MARA").cookie(admin))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].email").value("mara@mail.com"))
                // a lista nunca leva hashes
                .andExpect(jsonPath("$.items[0].passwordHash").doesNotExist());
        mvc.perform(get("/api/v1/admin/users").param("role", "listener").cookie(admin)).andExpect(jsonPath("$.total").value(3));
        mvc.perform(get("/api/v1/admin/users").param("role", "admin").cookie(admin)).andExpect(jsonPath("$.total").value(1));
        mvc.perform(get("/api/v1/admin/users").param("role", "hacker").cookie(admin)).andExpect(status().isBadRequest());
    }

    @Test
    void suspendingEndsSessionsAndBlocksLogin() throws Exception {
        Cookie[] mara = signup("mara@mail.com");
        String id = users.findByEmail("mara@mail.com").orElseThrow().getId();
        Cookie[] admin = login(ADMIN, ADMIN_PW);

        mvc.perform(json(post("/api/v1/admin/users/" + id + "/suspend"), "{\"reason\":\"spam\"}").cookie(admin))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("suspended"));
        mvc.perform(get("/api/v1/me").cookie(mara)).andExpect(status().isUnauthorized());
        mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"mara@mail.com\",\"password\":\"" + PW + "\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("account_suspended"));
        // palavra-passe errada continua a dar o erro de sempre (não revela que a conta existe)
        mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"mara@mail.com\",\"password\":\"errada-123\"}"))
                .andExpect(jsonPath("$.code").value("invalid_credentials"));

        mvc.perform(json(post("/api/v1/admin/users/" + id + "/reactivate"), "{}").cookie(admin)).andExpect(jsonPath("$.status").value("active"));
        mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"mara@mail.com\",\"password\":\"" + PW + "\"}")).andExpect(status().isOk());

        mvc.perform(get("/api/v1/admin/audit").cookie(admin))
                .andExpect(jsonPath("$.items[0].action").value("admin.user.reactivate"))
                .andExpect(jsonPath("$.items[1].action").value("admin.user.suspend"))
                .andExpect(jsonPath("$.items[1].details").value("spam"))
                .andExpect(jsonPath("$.items[1].actorEmail").value(ADMIN));
    }

    @Test
    void adminCannotLockThemselvesOut() throws Exception {
        Cookie[] admin = login(ADMIN, ADMIN_PW);
        String me = users.findByEmail(ADMIN).orElseThrow().getId();
        mvc.perform(json(post("/api/v1/admin/users/" + me + "/suspend"), "{}").cookie(admin))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("cannot_target_self"));
        mvc.perform(json(post("/api/v1/admin/users/" + me + "/admin"), "{\"admin\":false}").cookie(admin))
                .andExpect(jsonPath("$.code").value("cannot_target_self"));
        mvc.perform(delete("/api/v1/admin/users/" + me).with(csrf()).cookie(admin))
                .andExpect(jsonPath("$.code").value("cannot_target_self"));
    }

    @Test
    void editRolesAndSeeSessions() throws Exception {
        signup("mara@mail.com");
        String id = users.findByEmail("mara@mail.com").orElseThrow().getId();
        Cookie[] admin = login(ADMIN, ADMIN_PW);
        mvc.perform(json(patch("/api/v1/admin/users/" + id), "{\"roles\":[\"producer\"]}").cookie(admin))
                .andExpect(jsonPath("$.roles[0]").value("producer"));
        mvc.perform(get("/api/v1/admin/users/" + id).cookie(admin))
                .andExpect(jsonPath("$.sessions.length()").value(1))
                .andExpect(jsonPath("$.activity[0].action").value("admin.user.update"));
        mvc.perform(json(post("/api/v1/admin/users/" + id + "/logout"), "{}").cookie(admin)).andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/admin/users/" + id).cookie(admin)).andExpect(jsonPath("$.sessions.length()").value(0));
    }

    @Test
    void closingSignupsAndMaintenanceMode() throws Exception {
        Cookie[] mara = signup("mara@mail.com");
        Cookie[] admin = login(ADMIN, ADMIN_PW);
        mvc.perform(json(put("/api/v1/admin/settings"), "{\"announcement\":\"Voltamos já\",\"signupsOpen\":false,\"maintenance\":true}").cookie(admin))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/settings/public"))
                .andExpect(jsonPath("$.announcement").value("Voltamos já"))
                .andExpect(jsonPath("$.maintenance").value(true));
        mvc.perform(json(post("/api/v1/auth/signup"), "{\"email\":\"novo@mail.com\",\"password\":\"" + PW + "\"}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("signups_closed"));
        // em manutenção: quem não é admin não mexe em nada, mas ainda vê a própria conta
        mvc.perform(json(patch("/api/v1/me"), "{\"name\":\"Mara\"}").cookie(mara))
                .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("maintenance"));
        mvc.perform(get("/api/v1/me").cookie(mara)).andExpect(status().isOk());
        mvc.perform(json(patch("/api/v1/me"), "{\"name\":\"Admin\"}").cookie(admin)).andExpect(status().isOk());

        mvc.perform(json(put("/api/v1/admin/settings"), "{\"announcement\":\"\",\"signupsOpen\":true,\"maintenance\":false}").cookie(admin));
        mvc.perform(json(patch("/api/v1/me"), "{\"name\":\"Mara\"}").cookie(mara)).andExpect(status().isOk());
    }

    @Test
    void adminDeletesAUser() throws Exception {
        Cookie[] mara = signup("mara@mail.com");
        String id = users.findByEmail("mara@mail.com").orElseThrow().getId();
        mvc.perform(delete("/api/v1/admin/users/" + id).with(csrf()).cookie(login(ADMIN, ADMIN_PW))).andExpect(status().isNoContent());
        assertThat(users.findById(id)).isEmpty();
        mvc.perform(get("/api/v1/me").cookie(mara)).andExpect(status().isUnauthorized());
    }

    @Test
    void systemStatus() throws Exception {
        mvc.perform(get("/api/v1/admin/system").cookie(login(ADMIN, ADMIN_PW)))
                .andExpect(jsonPath("$.database").value("up"))
                .andExpect(jsonPath("$.redis").value("up"));
    }

    // ---------- ajudas

    private Cookie[] signup(String email) throws Exception {
        return cookies(mvc.perform(json(post("/api/v1/auth/signup"), "{\"email\":\"" + email + "\",\"password\":\"" + PW + "\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse());
    }

    private Cookie[] login(String email, String password) throws Exception {
        return cookies(mvc.perform(json(post("/api/v1/auth/login"), "{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk()).andReturn().getResponse());
    }

    private static MockHttpServletRequestBuilder json(MockHttpServletRequestBuilder b, String body) {
        return b.with(csrf()).contentType(MediaType.APPLICATION_JSON).content(body);
    }

    private static Cookie[] cookies(MockHttpServletResponse res) {
        return Arrays.stream(res.getCookies()).filter(c -> c.getName().startsWith("tb_") && c.getMaxAge() != 0).toArray(Cookie[]::new);
    }
}
