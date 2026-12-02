package com.takebox.api.common.web;

import jakarta.servlet.http.HttpServletRequest;

/**
 * O IP de quem faz o pedido. Com server.forward-headers-strategy=native, o Tomcat já o lê do
 * X-Forwarded-For do proxy de confiança; nunca se lê o cabeçalho à mão (qualquer cliente o pode inventar).
 */
public final class ClientIp {

    private ClientIp() {}

    public static String of(HttpServletRequest request) {
        String ip = request.getRemoteAddr();
        return ip == null || ip.isBlank() ? "unknown" : ip;
    }
}
