-- 允许同一外部身份经历「绑定 → 解绑 → 重新绑定 → 再次解绑」：
-- 原 idx_identities_source_subject 把 status 纳入全量唯一索引，导致第二次解绑写入
-- status='revoked' 时与历史 revoked 记录撞唯一约束。收窄为仅对 active 唯一。
DROP INDEX IF EXISTS idx_identities_source_subject;
CREATE UNIQUE INDEX IF NOT EXISTS idx_identities_source_subject
    ON identities (tenant_id, provider, source_namespace, external_id)
    WHERE status = 'active';
