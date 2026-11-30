-- B2: role ownership is independent from scope; no name creates platform grants.
ALTER TABLE tenants ADD COLUMN kind VARCHAR(20) NOT NULL DEFAULT 'business' CHECK (kind IN ('business','platform'));
ALTER TABLE roles ADD COLUMN scope_type VARCHAR(20) NOT NULL DEFAULT 'organization' CHECK (scope_type IN ('tenant','organization')),
 ADD CONSTRAINT uk_roles_tenant_id UNIQUE (tenant_id,id);
-- An optional, operator-reviewed ID mapping preserves proven legacy tenant roles.
-- Empty organization fields/bindings alone never prove tenant-wide authority.
CREATE TABLE IF NOT EXISTS role_scope_migration_decisions (
 tenant_id VARCHAR(36) NOT NULL, role_id VARCHAR(36) NOT NULL, reason VARCHAR(512) NOT NULL,
 PRIMARY KEY(tenant_id,role_id)
);
UPDATE roles r SET scope_type='tenant' WHERE COALESCE(r.org_id,'')=''
 AND EXISTS (SELECT 1 FROM role_scope_migration_decisions d WHERE d.tenant_id=r.tenant_id AND d.role_id=r.id AND d.reason<>'')
 AND NOT EXISTS (SELECT 1 FROM role_bindings b WHERE b.tenant_id=r.tenant_id AND b.role_id=r.id AND COALESCE(b.org_id,'')<>'');
ALTER TABLE roles ADD CONSTRAINT ck_role_scope_owner CHECK (scope_type='organization' OR COALESCE(org_id,'')='');
ALTER TABLE role_bindings ADD COLUMN source_type VARCHAR(20) NOT NULL DEFAULT 'unverified';
UPDATE role_bindings b SET source_type='tenant' WHERE COALESCE(b.org_id,'')='' AND b.membership_id IS NULL
 AND EXISTS (SELECT 1 FROM roles r WHERE r.id=b.role_id AND r.tenant_id=b.tenant_id AND r.scope_type='tenant' AND r.deleted_at IS NULL);
UPDATE role_bindings b SET source_type='membership' WHERE COALESCE(b.org_id,'')<>'' AND b.membership_id IS NOT NULL
 AND EXISTS (SELECT 1 FROM roles r WHERE r.id=b.role_id AND r.tenant_id=b.tenant_id AND r.scope_type='organization' AND r.deleted_at IS NULL AND (COALESCE(r.org_id,'')='' OR r.org_id=b.org_id))
 AND EXISTS (SELECT 1 FROM user_orgs m WHERE m.id=b.membership_id AND m.tenant_id=b.tenant_id AND m.user_id=b.user_id AND m.org_id=b.org_id);
UPDATE role_bindings SET revoked_at=COALESCE(revoked_at,now()) WHERE source_type='unverified';
UPDATE role_bindings SET inherit=false WHERE source_type='tenant';
ALTER TABLE role_bindings ALTER COLUMN source_type SET DEFAULT 'membership',
 ADD CONSTRAINT ck_binding_source CHECK ((source_type='tenant' AND COALESCE(org_id,'')='' AND membership_id IS NULL AND NOT inherit) OR (source_type='membership' AND COALESCE(org_id,'')<>'' AND membership_id IS NOT NULL) OR (source_type='unverified' AND revoked_at IS NOT NULL)),
 ADD CONSTRAINT uk_bindings_tenant_id UNIQUE (tenant_id,id);
-- Do not retain inheritance edges that cross authority domains.
UPDATE roles child SET parent_id=NULL WHERE COALESCE(child.parent_id,'')<>'' AND NOT EXISTS
 (SELECT 1 FROM roles parent WHERE parent.id=child.parent_id AND parent.tenant_id=child.tenant_id AND parent.scope_type=child.scope_type AND parent.deleted_at IS NULL AND (COALESCE(parent.org_id,'')='' OR parent.org_id=child.org_id));
CREATE TABLE role_delegations (
 id VARCHAR(36) PRIMARY KEY, tenant_id VARCHAR(36) NOT NULL, delegate_binding_id VARCHAR(36) NOT NULL, role_id VARCHAR(36) NOT NULL,
 scope_type VARCHAR(20) NOT NULL, org_id VARCHAR(36), inherit BOOLEAN NOT NULL DEFAULT false,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), revoked_at TIMESTAMPTZ, expires_at TIMESTAMPTZ,
 CONSTRAINT fk_delegation_source FOREIGN KEY (tenant_id,delegate_binding_id) REFERENCES role_bindings(tenant_id,id),
 CONSTRAINT fk_delegation_role FOREIGN KEY (tenant_id,role_id) REFERENCES roles(tenant_id,id),
 CONSTRAINT ck_delegation_scope CHECK ((scope_type='tenant' AND COALESCE(org_id,'')='' AND NOT inherit) OR (scope_type='organization' AND COALESCE(org_id,'')<>''))
);
CREATE INDEX idx_delegation_source ON role_delegations(tenant_id,delegate_binding_id);
CREATE TABLE platform_domains (id VARCHAR(20) PRIMARY KEY CHECK (id='platform'), tenant_id VARCHAR(36) NOT NULL UNIQUE REFERENCES tenants(id));
CREATE TABLE platform_accounts (
 tenant_id VARCHAR(36) NOT NULL REFERENCES platform_domains(tenant_id), user_id VARCHAR(36) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,user_id), FOREIGN KEY(tenant_id,user_id) REFERENCES users(tenant_id,id)
);
CREATE TABLE platform_grants (
 id VARCHAR(36) PRIMARY KEY, tenant_id VARCHAR(36) NOT NULL, user_id VARCHAR(36) NOT NULL,
 capability VARCHAR(64) NOT NULL CHECK (capability IN ('superadmin','tenant.manage','platform.manage','platform.grants.manage')),
 target_tenant_id VARCHAR(36) REFERENCES tenants(id), created_at TIMESTAMPTZ NOT NULL DEFAULT now(), revoked_at TIMESTAMPTZ, expires_at TIMESTAMPTZ,
 FOREIGN KEY(tenant_id,user_id) REFERENCES platform_accounts(tenant_id,user_id),
 CONSTRAINT ck_platform_grant_scope CHECK (capability='tenant.manage' OR target_tenant_id IS NULL)
);
CREATE INDEX idx_platform_grant_subject ON platform_grants(tenant_id,user_id);
