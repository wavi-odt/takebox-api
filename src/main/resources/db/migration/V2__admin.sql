-- Administração: quem é admin, contas suspensas, último login, registo de ações e definições da app.
ALTER TABLE users
    ADD COLUMN admin            BOOLEAN      NOT NULL DEFAULT FALSE,
    ADD COLUMN status           VARCHAR(16)  NOT NULL DEFAULT 'active',
    ADD COLUMN suspended_reason VARCHAR(300)     NULL,
    ADD COLUMN last_login_at    TIMESTAMP(6)     NULL;

CREATE INDEX ix_users_created_at ON users (created_at);

-- Registo de ações sensíveis (admin e segurança). Só se acrescenta; nunca se altera nem apaga pela app.
CREATE TABLE audit_log (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    at          TIMESTAMP(6) NOT NULL,
    -- quem fez (NULL = o sistema)
    actor_id    VARCHAR(36)      NULL,
    actor_email VARCHAR(254)     NULL,
    action      VARCHAR(64)  NOT NULL,
    target_type VARCHAR(32)      NULL,
    target_id   VARCHAR(64)      NULL,
    ip          VARCHAR(64)      NULL,
    details     VARCHAR(1000)    NULL,
    PRIMARY KEY (id),
    INDEX ix_audit_at (at),
    INDEX ix_audit_target (target_type, target_id),
    INDEX ix_audit_actor (actor_id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Definições da app que o admin muda sem novo deploy.
CREATE TABLE app_settings (
    name       VARCHAR(64)   NOT NULL,
    value      VARCHAR(2000) NOT NULL,
    updated_at TIMESTAMP(6)  NOT NULL,
    PRIMARY KEY (name)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;
