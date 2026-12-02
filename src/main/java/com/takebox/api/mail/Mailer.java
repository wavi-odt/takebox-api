package com.takebox.api.mail;

/**
 * Os emails que a API envia. Os envios são assíncronos: a resposta ao pedido não espera pelo email,
 * e assim o tempo de resposta não revela se a conta existe.
 */
public interface Mailer {

    void loginCode(String to, String code);

    void verifyEmail(String to, String link);

    void passwordReset(String to, String link);

    void confirmNewEmail(String to, String link);

    /** Aviso para o email antigo quando o email da conta muda, ou para o atual quando a palavra-passe muda. */
    void securityNotice(String to, String what);
}
