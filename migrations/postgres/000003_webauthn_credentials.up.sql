-- WebAuthn / Passkey 凭据：公钥与认证器元数据以 JSON 存储，凭据 ID 单独列便于断言查找。
CREATE TABLE webauthn_credentials (
    id             VARCHAR(64) PRIMARY KEY,
    tenant_id      VARCHAR(36) NOT NULL REFERENCES tenants(id),
    user_id        VARCHAR(36) NOT NULL REFERENCES users(id),
    credential_id  BYTEA NOT NULL,
    data           JSONB NOT NULL,
    sign_count     BIGINT NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at   TIMESTAMPTZ
);
CREATE UNIQUE INDEX idx_webauthn_cred_tenant_cred ON webauthn_credentials(tenant_id, credential_id);
CREATE INDEX idx_webauthn_cred_tenant_user ON webauthn_credentials(tenant_id, user_id);
