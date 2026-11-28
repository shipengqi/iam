-- WebAuthn / Passkey 凭据（字段与 Postgres 版本对齐）。
CREATE TABLE webauthn_credentials (
    id             VARCHAR(64) NOT NULL PRIMARY KEY,
    tenant_id      VARCHAR(36) NOT NULL,
    user_id        VARCHAR(36) NOT NULL,
    credential_id  VARBINARY(1024) NOT NULL,
    data           JSON NOT NULL,
    sign_count     BIGINT NOT NULL DEFAULT 0,
    created_at     DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    last_used_at   DATETIME(6) NULL,
    CONSTRAINT fk_webauthn_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    CONSTRAINT fk_webauthn_user FOREIGN KEY (user_id) REFERENCES users(id),
    UNIQUE KEY idx_webauthn_cred_tenant_cred (tenant_id, credential_id),
    KEY idx_webauthn_cred_tenant_user (tenant_id, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
