-- MySQL DDL 隐式提交；失败后在隔离库按备份恢复，不直接重跑半迁移。
ALTER TABLE users ADD COLUMN credential_version BIGINT NOT NULL DEFAULT 1,
 ADD COLUMN mfa_required BOOLEAN NOT NULL DEFAULT false, ADD COLUMN primary_membership_id VARCHAR(36),
 ADD CONSTRAINT uk_users_tenant_id UNIQUE (tenant_id,id), ADD CONSTRAINT ck_credential_version CHECK (credential_version > 0);
UPDATE users SET status = 'suspended' WHERE status = 'disabled';
UPDATE users SET mfa_required = mfa_enabled;
ALTER TABLE users ADD CONSTRAINT ck_users_account_status CHECK (status IN ('active','suspended'));
ALTER TABLE orgs ADD CONSTRAINT uk_orgs_tenant_id UNIQUE (tenant_id,id);
ALTER TABLE user_orgs ADD COLUMN id VARCHAR(36), ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'active',
 ADD COLUMN title VARCHAR(255), ADD COLUMN ended_at DATETIME(6),
 ADD COLUMN updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6);
UPDATE user_orgs SET id = CONCAT('m_', MD5(CONCAT(tenant_id,':',user_id,':',org_id)));
UPDATE users u JOIN (SELECT tenant_id,user_id,MIN(id) AS id FROM user_orgs WHERE is_primary = 1 GROUP BY tenant_id,user_id HAVING COUNT(*) = 1) m
 ON m.tenant_id = u.tenant_id AND m.user_id = u.id SET u.primary_membership_id = m.id;
ALTER TABLE user_orgs DROP PRIMARY KEY, DROP COLUMN is_primary, MODIFY id VARCHAR(36) NOT NULL, ADD PRIMARY KEY(id),
 ADD COLUMN current_org_id VARCHAR(36) GENERATED ALWAYS AS (IF(ended_at IS NULL,org_id,NULL)) STORED,
 ADD CONSTRAINT uk_membership_owner UNIQUE (tenant_id,user_id,id),
 ADD CONSTRAINT uk_membership_current UNIQUE (tenant_id,user_id,current_org_id),
 ADD CONSTRAINT ck_membership_state CHECK ((status IN ('active','suspended') AND ended_at IS NULL) OR (status = 'ended' AND ended_at IS NOT NULL)),
 ADD CONSTRAINT fk_membership_user FOREIGN KEY (tenant_id,user_id) REFERENCES users(tenant_id,id),
 ADD CONSTRAINT fk_membership_org FOREIGN KEY (tenant_id,org_id) REFERENCES orgs(tenant_id,id);
ALTER TABLE users ADD CONSTRAINT fk_primary_membership FOREIGN KEY (tenant_id,id,primary_membership_id) REFERENCES user_orgs(tenant_id,user_id,id);
ALTER TABLE role_bindings ADD COLUMN membership_id VARCHAR(36), ADD COLUMN revoked_at DATETIME(6), ADD COLUMN expires_at DATETIME(6);
ALTER TABLE role_bindings DROP INDEX uk_role_bindings,
 ADD COLUMN current_role_id VARCHAR(36) GENERATED ALWAYS AS (IF(revoked_at IS NULL,role_id,NULL)) STORED,
 ADD COLUMN binding_org_id VARCHAR(36) GENERATED ALWAYS AS (COALESCE(org_id,'')) STORED,
 ADD CONSTRAINT uk_binding_current UNIQUE(tenant_id,binding_org_id,user_id,current_role_id);
UPDATE role_bindings SET org_id = NULL WHERE org_id = '';
UPDATE role_bindings b JOIN user_orgs m ON b.tenant_id = m.tenant_id AND b.user_id = m.user_id AND b.org_id = m.org_id AND m.ended_at IS NULL SET b.membership_id = m.id;
UPDATE role_bindings SET revoked_at = CURRENT_TIMESTAMP(6) WHERE org_id IS NOT NULL AND membership_id IS NULL;
ALTER TABLE role_bindings ADD CONSTRAINT fk_binding_membership FOREIGN KEY (tenant_id,user_id,membership_id) REFERENCES user_orgs(tenant_id,user_id,id),
 ADD INDEX idx_binding_membership(tenant_id,membership_id);
CREATE TABLE authenticators (
 id VARCHAR(36) PRIMARY KEY, tenant_id VARCHAR(36) NOT NULL, user_id VARCHAR(36) NOT NULL,
 kind VARCHAR(20) NOT NULL, status VARCHAR(20) NOT NULL DEFAULT 'pending', secret_ciphertext TEXT, last_used_step BIGINT,
 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6), confirmed_at DATETIME(6), revoked_at DATETIME(6),
 current_totp_user VARCHAR(36) GENERATED ALWAYS AS (IF(kind = 'totp' AND revoked_at IS NULL,user_id,NULL)) STORED,
 CONSTRAINT uk_authenticator_owner UNIQUE(tenant_id,user_id,id),
 CONSTRAINT uk_totp_current UNIQUE(tenant_id,current_totp_user),
 CONSTRAINT fk_authenticator_user FOREIGN KEY(tenant_id,user_id) REFERENCES users(tenant_id,id),
 CONSTRAINT ck_authenticator_kind CHECK (kind IN ('totp','webauthn')),
 CONSTRAINT ck_authenticator_state CHECK ((status = 'pending' AND confirmed_at IS NULL AND revoked_at IS NULL) OR (status = 'active' AND confirmed_at IS NOT NULL AND revoked_at IS NULL) OR (status = 'revoked' AND revoked_at IS NOT NULL)),
 INDEX idx_authenticator_user(tenant_id,user_id,status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE recovery_batches (
 id VARCHAR(36) PRIMARY KEY, tenant_id VARCHAR(36) NOT NULL, user_id VARCHAR(36) NOT NULL, authenticator_id VARCHAR(36) NOT NULL,
 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6), revoked_at DATETIME(6),
 current_authenticator_id VARCHAR(36) GENERATED ALWAYS AS (IF(revoked_at IS NULL,authenticator_id,NULL)) STORED,
 CONSTRAINT uk_recovery_batch_tenant UNIQUE(tenant_id,id),
 CONSTRAINT uk_recovery_current UNIQUE(tenant_id,current_authenticator_id),
 CONSTRAINT fk_recovery_authenticator FOREIGN KEY(tenant_id,user_id,authenticator_id) REFERENCES authenticators(tenant_id,user_id,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE recovery_codes (
 id VARCHAR(36) PRIMARY KEY, tenant_id VARCHAR(36) NOT NULL, batch_id VARCHAR(36) NOT NULL, salt VARCHAR(64) NOT NULL, digest VARCHAR(64) NOT NULL, used_at DATETIME(6),
 CONSTRAINT fk_recovery_code_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES recovery_batches(tenant_id,id), INDEX idx_recovery_batch(tenant_id,batch_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
ALTER TABLE webauthn_credentials ADD COLUMN authenticator_id VARCHAR(36);
INSERT INTO authenticators(id,tenant_id,user_id,kind,status,created_at)
 SELECT CONCAT('a_',MD5(id)),tenant_id,user_id,'webauthn','pending',created_at FROM webauthn_credentials;
UPDATE webauthn_credentials SET authenticator_id = CONCAT('a_',MD5(id));
ALTER TABLE webauthn_credentials MODIFY authenticator_id VARCHAR(36) NOT NULL,
 ADD CONSTRAINT fk_webauthn_authenticator FOREIGN KEY(tenant_id,user_id,authenticator_id) REFERENCES authenticators(tenant_id,user_id,id);
