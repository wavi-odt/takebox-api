package com.takebox.api.mail;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/** Só para desenvolvimento (takebox.mail.mode=log): escreve os emails no log em vez de os enviar. */
@Component
@ConditionalOnProperty(name = "takebox.mail.mode", havingValue = "log")
public class LogMailer implements Mailer {

    private static final Logger log = LoggerFactory.getLogger(LogMailer.class);

    public LogMailer() {
        log.warn("takebox.mail.mode=log: os emails (com códigos e links) vão para o log. Nunca uses isto em produção.");
    }

    @Async
    @Override
    public void loginCode(String to, String code) {
        log.info("[email para {}] Código para entrar: {}", to, code);
    }

    @Async
    @Override
    public void verifyEmail(String to, String link) {
        log.info("[email para {}] Confirma o teu email: {}", to, link);
    }

    @Async
    @Override
    public void passwordReset(String to, String link) {
        log.info("[email para {}] Repor a palavra-passe: {}", to, link);
    }

    @Async
    @Override
    public void confirmNewEmail(String to, String link) {
        log.info("[email para {}] Confirma o novo email: {}", to, link);
    }

    @Async
    @Override
    public void securityNotice(String to, String what) {
        log.info("[email para {}] Aviso de segurança: {}", to, what);
    }
}
