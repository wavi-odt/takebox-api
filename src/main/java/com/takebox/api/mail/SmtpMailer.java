package com.takebox.api.mail;

import com.takebox.api.config.AppProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/**
 * Envio por SMTP (takebox.mail.mode=smtp). Texto simples por agora; os modelos HTML de emails/
 * do frontend entram numa fase seguinte. Nunca escreve códigos nem links no log.
 */
@Component
@ConditionalOnProperty(name = "takebox.mail.mode", havingValue = "smtp", matchIfMissing = true)
public class SmtpMailer implements Mailer {

    private static final Logger log = LoggerFactory.getLogger(SmtpMailer.class);

    private final JavaMailSender sender;
    private final AppProperties props;

    public SmtpMailer(JavaMailSender sender, AppProperties props) {
        this.sender = sender;
        this.props = props;
    }

    @Async
    @Override
    public void loginCode(String to, String code) {
        send(to, "O teu código do Takebox: " + code,
                "O teu código para entrar no Takebox é " + code + ".\n\nVale 10 minutos. Se não foste tu, ignora este email.");
    }

    @Async
    @Override
    public void verifyEmail(String to, String link) {
        send(to, "Confirma o teu email", "Confirma o email da tua conta Takebox:\n\n" + link + "\n\nO link vale 24 horas.");
    }

    @Async
    @Override
    public void passwordReset(String to, String link) {
        send(to, "Repor a palavra-passe",
                "Pediste para repor a palavra-passe do Takebox:\n\n" + link + "\n\nO link vale 30 minutos. Se não foste tu, ignora este email; a tua palavra-passe não muda.");
    }

    @Async
    @Override
    public void confirmNewEmail(String to, String link) {
        send(to, "Confirma o novo email", "Confirma que este é o novo email da tua conta Takebox:\n\n" + link + "\n\nO link vale 24 horas.");
    }

    @Async
    @Override
    public void securityNotice(String to, String what) {
        send(to, "Aviso de segurança do Takebox", what + "\n\nSe não foste tu, repõe já a palavra-passe e fala connosco.");
    }

    private void send(String to, String subject, String text) {
        SimpleMailMessage m = new SimpleMailMessage();
        m.setFrom(props.mail().from());
        m.setTo(to);
        m.setSubject(subject);
        m.setText(text);
        try {
            sender.send(m);
        } catch (MailException e) {
            log.error("Falha ao enviar email ({})", subject, e);
        }
    }
}
