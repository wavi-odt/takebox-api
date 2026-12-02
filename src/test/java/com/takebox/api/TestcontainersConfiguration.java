package com.takebox.api;

import com.takebox.api.mail.Mailer;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.MySQLContainer;
import org.testcontainers.utility.DockerImageName;

/** MySQL e Redis reais em contentores (o mesmo motor que em produção). Precisa do Docker a correr. */
@TestConfiguration(proxyBeanMethods = false)
public class TestcontainersConfiguration {

    @Bean
    @ServiceConnection
    MySQLContainer<?> mysql() {
        return new MySQLContainer<>(DockerImageName.parse("mysql:8.4"));
    }

    @Bean
    @ServiceConnection(name = "redis")
    GenericContainer<?> redis() {
        return new GenericContainer<>(DockerImageName.parse("redis:7.4-alpine")).withExposedPorts(6379);
    }

    @Bean
    CapturingMailer mailer() {
        return new CapturingMailer();
    }

    /** Guarda os emails em vez de os enviar, para os testes lerem códigos e links. */
    public static class CapturingMailer implements Mailer {

        public record Sent(String to, String kind, String value) {}

        public final List<Sent> sent = new CopyOnWriteArrayList<>();

        @Override public void loginCode(String to, String code) { sent.add(new Sent(to, "code", code)); }
        @Override public void verifyEmail(String to, String link) { sent.add(new Sent(to, "verify", link)); }
        @Override public void passwordReset(String to, String link) { sent.add(new Sent(to, "reset", link)); }
        @Override public void confirmNewEmail(String to, String link) { sent.add(new Sent(to, "change", link)); }
        @Override public void securityNotice(String to, String what) { sent.add(new Sent(to, "notice", what)); }

        public String last(String to, String kind) {
            for (int i = sent.size() - 1; i >= 0; i--) {
                Sent s = sent.get(i);
                if (s.to().equals(to) && s.kind().equals(kind)) return s.value();
            }
            throw new AssertionError("Nenhum email '" + kind + "' para " + to);
        }

        public static String token(String link) {
            return link.substring(link.indexOf("token=") + 6);
        }
    }
}
