-- 应用域名验证记录（RFC 9728 protected resource metadata 作为唯一信任根）。
--
-- 验证方式只有一种：IAM 签发一次性挑战值，应用在公开 HTTPS 域名的
-- /.well-known/oauth-protected-resource 中回显。没有 method 列，避免留下
-- "多路径信任根" 的语义分叉。
CREATE TABLE IF NOT EXISTS app_verified_domains (
    id          VARCHAR(36) PRIMARY KEY,
    tenant_id   VARCHAR(36) NOT NULL,
    app_id      VARCHAR(36) NOT NULL,
    domain      VARCHAR(253) NOT NULL,
    challenge   VARCHAR(255) NOT NULL,
    status      VARCHAR(16) NOT NULL,
    verified_at TIMESTAMPTZ,
    expires_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_vd_status CHECK (status IN ('pending','verified','expired','suspended')),
    CONSTRAINT fk_vd_app FOREIGN KEY (tenant_id, app_id) REFERENCES apps(tenant_id, id)
);

CREATE UNIQUE INDEX IF NOT EXISTS uk_app_domain ON app_verified_domains (tenant_id, app_id, domain);
CREATE INDEX IF NOT EXISTS idx_vd_expiry ON app_verified_domains (status, expires_at);
