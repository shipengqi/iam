-- R-25/B6：条款/隐私版本化同意。发布与接受记录分离，历史版本保留。
CREATE TABLE IF NOT EXISTS terms_versions (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL,
    kind VARCHAR(16) NOT NULL,
    version VARCHAR(32) NOT NULL,
    content TEXT NOT NULL,
    content_hash VARCHAR(64) NOT NULL,
    effective_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_terms_versions_tenant_kind_version
    ON terms_versions (tenant_id, kind, version);
CREATE INDEX IF NOT EXISTS idx_terms_versions_active
    ON terms_versions (tenant_id, kind, effective_at DESC);

CREATE TABLE IF NOT EXISTS user_terms_acceptances (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL,
    user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    version_id VARCHAR(64) NOT NULL REFERENCES terms_versions(id) ON DELETE CASCADE,
    ip VARCHAR(64) NOT NULL DEFAULT '',
    user_agent VARCHAR(512) NOT NULL DEFAULT '',
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_user_terms_acceptance
    ON user_terms_acceptances (tenant_id, user_id, version_id);
CREATE INDEX IF NOT EXISTS idx_user_terms_acceptance_user
    ON user_terms_acceptances (tenant_id, user_id, accepted_at DESC);
