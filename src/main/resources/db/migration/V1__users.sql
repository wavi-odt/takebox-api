-- Contas. O email guarda-se sempre em minúsculas e sem espaços (normalizado na aplicação).
CREATE TABLE users (
    id              VARCHAR(36)  NOT NULL,
    email           VARCHAR(254) NOT NULL,
    -- NULL nas contas criadas com código por email (ou Google), que ainda não têm palavra-passe
    password_hash   VARCHAR(255)     NULL,
    name            VARCHAR(60)  NOT NULL,
    -- papéis separados por vírgulas: producer, artist (vazio = quem só ouve)
    roles           VARCHAR(64)  NOT NULL DEFAULT '',
    onboarded       BOOLEAN      NOT NULL DEFAULT FALSE,
    email_verified  BOOLEAN      NOT NULL DEFAULT FALSE,
    -- novo email à espera de confirmação
    pending_email   VARCHAR(254)     NULL,
    created_at      TIMESTAMP(6) NOT NULL,
    updated_at      TIMESTAMP(6) NOT NULL,
    version         BIGINT       NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    CONSTRAINT uk_users_email UNIQUE (email)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;
