-- R-08/B3：组 → 角色绑定。独立于 role_bindings，避免把组语义塞进
-- EffectiveBindings 的 tenant/membership 不变式；授权时由 policysnapshot
-- 把组成员展开为 user subject。B3 只支持 tenant 级绑定，org_id 恒 NULL。
CREATE TABLE IF NOT EXISTS group_role_bindings (
    id         VARCHAR(36) PRIMARY KEY,
    tenant_id  VARCHAR(36) NOT NULL,
    group_id   VARCHAR(36) NOT NULL,
    role_id    VARCHAR(36) NOT NULL,
    org_id     VARCHAR(36),
    inherit    BOOLEAN NOT NULL DEFAULT false,
    revoked_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 同一组同一角色只允许一条有效绑定；撤回后可用新 id 重新绑定。
CREATE UNIQUE INDEX IF NOT EXISTS uq_group_role_binding_active
    ON group_role_bindings (tenant_id, group_id, role_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_group_role_binding_group
    ON group_role_bindings (tenant_id, group_id);
