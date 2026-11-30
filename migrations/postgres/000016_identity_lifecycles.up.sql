-- B1：共享账号、成员生命周期及长期认证器。需先备份；不升级旧认证事实。
ALTER TABLE users ADD COLUMN credential_version BIGINT NOT NULL DEFAULT 1 CHECK (credential_version > 0),
 ADD COLUMN mfa_required BOOLEAN NOT NULL DEFAULT false,
 ADD COLUMN primary_membership_id VARCHAR(36),
 ADD CONSTRAINT uk_users_tenant_id UNIQUE (tenant_id, id);
UPDATE users SET status = 'suspended' WHERE status = 'disabled';
UPDATE users SET mfa_required = mfa_enabled;
ALTER TABLE users ADD CONSTRAINT ck_users_account_status CHECK (status IN ('active','suspended'));
ALTER TABLE orgs ADD CONSTRAINT uk_orgs_tenant_id UNIQUE (tenant_id, id);

ALTER TABLE user_orgs ADD COLUMN id VARCHAR(36),
 ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'active',
 ADD COLUMN title VARCHAR(255), ADD COLUMN ended_at TIMESTAMPTZ,
 ADD COLUMN updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
UPDATE user_orgs SET id = 'm_' || md5(tenant_id || ':' || user_id || ':' || org_id);
-- 多个主组织标記属于不明确资料，不任选一份。保留统计后由管理路径重设。
UPDATE users u SET primary_membership_id = m.id FROM user_orgs m
 WHERE m.tenant_id = u.tenant_id AND m.user_id = u.id AND m.is_primary
 AND (SELECT count(*) FROM user_orgs p WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id AND p.is_primary) = 1;
ALTER TABLE user_orgs DROP CONSTRAINT user_orgs_pkey, DROP COLUMN is_primary,
 ALTER COLUMN id SET NOT NULL, ADD PRIMARY KEY (id),
 ADD CONSTRAINT uk_membership_owner UNIQUE (tenant_id,user_id,id),
 ADD CONSTRAINT ck_membership_state CHECK ((status IN ('active','suspended') AND ended_at IS NULL) OR (status = 'ended' AND ended_at IS NOT NULL)),
 ADD CONSTRAINT fk_membership_user FOREIGN KEY (tenant_id,user_id) REFERENCES users(tenant_id,id),
 ADD CONSTRAINT fk_membership_org FOREIGN KEY (tenant_id,org_id) REFERENCES orgs(tenant_id,id);
CREATE UNIQUE INDEX uk_membership_current ON user_orgs(tenant_id,user_id,org_id) WHERE ended_at IS NULL;
ALTER TABLE users ADD CONSTRAINT fk_primary_membership FOREIGN KEY (tenant_id,id,primary_membership_id) REFERENCES user_orgs(tenant_id,user_id,id);

ALTER TABLE role_bindings ADD COLUMN membership_id VARCHAR(36), ADD COLUMN revoked_at TIMESTAMPTZ, ADD COLUMN expires_at TIMESTAMPTZ;
ALTER TABLE role_bindings DROP CONSTRAINT role_bindings_tenant_id_org_id_user_id_role_id_key;
CREATE UNIQUE INDEX uk_binding_current ON role_bindings(tenant_id,COALESCE(org_id,''),user_id,role_id) WHERE revoked_at IS NULL;
UPDATE role_bindings SET org_id = NULL WHERE org_id = '';
UPDATE role_bindings b SET membership_id = m.id FROM user_orgs m
 WHERE b.tenant_id = m.tenant_id AND b.user_id = m.user_id AND b.org_id = m.org_id AND m.ended_at IS NULL;
UPDATE role_bindings SET revoked_at = now() WHERE org_id IS NOT NULL AND membership_id IS NULL;
ALTER TABLE role_bindings ADD CONSTRAINT fk_binding_membership FOREIGN KEY (tenant_id,user_id,membership_id) REFERENCES user_orgs(tenant_id,user_id,id);
CREATE INDEX idx_binding_membership ON role_bindings(tenant_id,membership_id);

CREATE TABLE authenticators (
 id VARCHAR(36) PRIMARY KEY, tenant_id VARCHAR(36) NOT NULL, user_id VARCHAR(36) NOT NULL,
 kind VARCHAR(20) NOT NULL CHECK (kind IN ('totp','webauthn')),
 status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','revoked')),
 secret_ciphertext TEXT, last_used_step BIGINT, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 confirmed_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ,
 CONSTRAINT uk_authenticator_owner UNIQUE (tenant_id,user_id,id),
 CONSTRAINT fk_authenticator_user FOREIGN KEY (tenant_id,user_id) REFERENCES users(tenant_id,id),
 CONSTRAINT ck_authenticator_state CHECK ((status = 'pending' AND confirmed_at IS NULL AND revoked_at IS NULL) OR (status = 'active' AND confirmed_at IS NOT NULL AND revoked_at IS NULL) OR (status = 'revoked' AND revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX uk_totp_current ON authenticators(tenant_id,user_id) WHERE kind = 'totp' AND revoked_at IS NULL;
CREATE INDEX idx_authenticator_user ON authenticators(tenant_id,user_id,status);
CREATE TABLE recovery_batches (
 id VARCHAR(36) PRIMARY KEY, tenant_id VARCHAR(36) NOT NULL, user_id VARCHAR(36) NOT NULL,
 authenticator_id VARCHAR(36) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), revoked_at TIMESTAMPTZ,
 CONSTRAINT uk_recovery_batch_tenant UNIQUE (tenant_id,id),
 CONSTRAINT fk_recovery_authenticator FOREIGN KEY (tenant_id,user_id,authenticator_id) REFERENCES authenticators(tenant_id,user_id,id)
);
CREATE UNIQUE INDEX uk_recovery_current ON recovery_batches(tenant_id,authenticator_id) WHERE revoked_at IS NULL;
CREATE TABLE recovery_codes (
 id VARCHAR(36) PRIMARY KEY, tenant_id VARCHAR(36) NOT NULL, batch_id VARCHAR(36) NOT NULL,
 salt VARCHAR(64) NOT NULL, digest VARCHAR(64) NOT NULL, used_at TIMESTAMPTZ,
 CONSTRAINT fk_recovery_code_batch FOREIGN KEY (tenant_id,batch_id) REFERENCES recovery_batches(tenant_id,id)
);
CREATE INDEX idx_recovery_batch ON recovery_codes(tenant_id,batch_id);
ALTER TABLE webauthn_credentials ADD COLUMN authenticator_id VARCHAR(36);
INSERT INTO authenticators(id,tenant_id,user_id,kind,status,created_at)
 SELECT 'a_' || md5(id),tenant_id,user_id,'webauthn','pending',created_at FROM webauthn_credentials;
UPDATE webauthn_credentials SET authenticator_id = 'a_' || md5(id);
ALTER TABLE webauthn_credentials ALTER COLUMN authenticator_id SET NOT NULL,
 ADD CONSTRAINT fk_webauthn_authenticator FOREIGN KEY (tenant_id,user_id,authenticator_id) REFERENCES authenticators(tenant_id,user_id,id);
