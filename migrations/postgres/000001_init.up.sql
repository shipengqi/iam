-- IAM 初始表结构（PostgreSQL 16）
-- 所有租户表带 tenant_id；Session 类数据存 Redis，不建表。

CREATE TABLE tenants (
    id              VARCHAR(36) PRIMARY KEY,
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(255) NOT NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    domain          VARCHAR(255),
    storage_mode    VARCHAR(20) NOT NULL DEFAULT 'shared',
    auth_policy     JSONB NOT NULL DEFAULT '{}',
    password_policy JSONB NOT NULL DEFAULT '{}',
    login_policy    JSONB NOT NULL DEFAULT '{}',
    policy_version  BIGINT NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at      TIMESTAMPTZ
);
CREATE INDEX idx_tenants_status ON tenants(status) WHERE deleted_at IS NULL;

CREATE TABLE orgs (
    id         VARCHAR(36) PRIMARY KEY,
    tenant_id  VARCHAR(36) NOT NULL REFERENCES tenants(id),
    parent_id  VARCHAR(36),
    path       VARCHAR(512) NOT NULL,
    name       VARCHAR(255) NOT NULL,
    code       VARCHAR(64) NOT NULL,
    sort_order INT NOT NULL DEFAULT 0,
    status     VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ,
    UNIQUE (tenant_id, code)
);
CREATE INDEX idx_orgs_tenant_parent ON orgs(tenant_id, parent_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_orgs_tenant_path ON orgs(tenant_id, path);

CREATE TABLE users (
    id            VARCHAR(36) PRIMARY KEY,
    tenant_id     VARCHAR(36) NOT NULL REFERENCES tenants(id),
    username      VARCHAR(64),
    phone         VARCHAR(32),
    email         VARCHAR(255),
    password_hash VARCHAR(255) NOT NULL,
    display_name  VARCHAR(255),
    avatar_url    VARCHAR(512),
    status        VARCHAR(20) NOT NULL DEFAULT 'active',
    mfa_enabled   BOOLEAN NOT NULL DEFAULT false,
    failed_count  INT NOT NULL DEFAULT 0,
    locked_until  TIMESTAMPTZ,
    last_login_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at    TIMESTAMPTZ
);
CREATE UNIQUE INDEX idx_users_tenant_phone ON users(tenant_id, phone) WHERE phone IS NOT NULL AND deleted_at IS NULL;
CREATE UNIQUE INDEX idx_users_tenant_email ON users(tenant_id, email) WHERE email IS NOT NULL AND deleted_at IS NULL;
CREATE UNIQUE INDEX idx_users_tenant_username ON users(tenant_id, username) WHERE username IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX idx_users_tenant_status ON users(tenant_id, status) WHERE deleted_at IS NULL;

CREATE TABLE user_orgs (
    tenant_id  VARCHAR(36) NOT NULL,
    user_id    VARCHAR(36) NOT NULL REFERENCES users(id),
    org_id     VARCHAR(36) NOT NULL REFERENCES orgs(id),
    is_primary BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id, org_id)
);
CREATE INDEX idx_user_orgs_org ON user_orgs(tenant_id, org_id);

CREATE TABLE roles (
    id          VARCHAR(36) PRIMARY KEY,
    tenant_id   VARCHAR(36) NOT NULL REFERENCES tenants(id),
    org_id      VARCHAR(36),
    code        VARCHAR(64) NOT NULL,
    name        VARCHAR(255) NOT NULL,
    description VARCHAR(512),
    parent_id   VARCHAR(36),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at  TIMESTAMPTZ,
    UNIQUE (tenant_id, org_id, code)
);

CREATE TABLE permissions (
    id          VARCHAR(36) PRIMARY KEY,
    tenant_id   VARCHAR(36) NOT NULL REFERENCES tenants(id),
    code        VARCHAR(64) NOT NULL,
    resource    VARCHAR(255) NOT NULL,
    action      VARCHAR(64) NOT NULL,
    description VARCHAR(512),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, code)
);

CREATE TABLE role_bindings (
    id         VARCHAR(36) PRIMARY KEY,
    tenant_id  VARCHAR(36) NOT NULL,
    org_id     VARCHAR(36),
    user_id    VARCHAR(36) NOT NULL REFERENCES users(id),
    role_id    VARCHAR(36) NOT NULL REFERENCES roles(id),
    inherit    BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, org_id, user_id, role_id)
);
CREATE INDEX idx_role_bindings_user ON role_bindings(tenant_id, user_id);

CREATE TABLE apps (
    id              VARCHAR(36) PRIMARY KEY,
    tenant_id       VARCHAR(36) NOT NULL REFERENCES tenants(id),
    client_id       VARCHAR(128) NOT NULL,
    secret_hash     VARCHAR(255),
    name            VARCHAR(255) NOT NULL,
    redirect_uris   JSONB NOT NULL DEFAULT '[]',
    grant_types     JSONB NOT NULL DEFAULT '["authorization_code"]',
    allowed_origins JSONB NOT NULL DEFAULT '[]',
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, client_id)
);

CREATE TABLE tenant_brandings (
    id           VARCHAR(36) PRIMARY KEY,
    tenant_id    VARCHAR(36) NOT NULL REFERENCES tenants(id),
    config_json  JSONB NOT NULL DEFAULT '{}',
    version      INT NOT NULL DEFAULT 1,
    published_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id)
);

CREATE TABLE identities (
    id          VARCHAR(36) PRIMARY KEY,
    tenant_id   VARCHAR(36) NOT NULL,
    user_id     VARCHAR(36) NOT NULL REFERENCES users(id),
    provider    VARCHAR(64) NOT NULL,
    external_id VARCHAR(255) NOT NULL,
    metadata    JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, provider, external_id)
);

CREATE TABLE audit_logs (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  VARCHAR(36) NOT NULL,
    actor_id   VARCHAR(36),
    actor_type VARCHAR(20),
    action     VARCHAR(128) NOT NULL,
    target     VARCHAR(255),
    ip         VARCHAR(64),
    user_agent VARCHAR(512),
    metadata   JSONB NOT NULL DEFAULT '{}',
    hash       VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_tenant_time ON audit_logs(tenant_id, created_at DESC);

CREATE TABLE webhooks (
    id         VARCHAR(36) PRIMARY KEY,
    tenant_id  VARCHAR(36) NOT NULL,
    url        VARCHAR(512) NOT NULL,
    events     JSONB NOT NULL DEFAULT '[]',
    secret     VARCHAR(255) NOT NULL,
    status     VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
