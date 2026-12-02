package com.takebox.api.settings;

/**
 * Definições que o admin muda em direto.
 * announcement: aviso mostrado a todos no topo da app (vazio = nenhum).
 * signupsOpen: se dá para criar contas novas.
 * maintenance: se ligado, só admins usam a API (os outros recebem 503 "maintenance").
 */
public record AppSettings(String announcement, boolean signupsOpen, boolean maintenance) {

    public static final AppSettings DEFAULTS = new AppSettings("", true, false);
}
