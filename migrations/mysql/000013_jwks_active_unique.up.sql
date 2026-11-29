-- MySQL 8 不支持部分索引；用生成列模拟 PG 000012 的 WHERE status='active' 部分唯一索引。
-- active_key 仅在 active 时取 1；NULL 不参与唯一约束，因此多条 retired key 可以共存。
-- 不修改已执行的 000012，避免历史迁移漂移。

-- 历史并发竞态可能已留下多条 active：先幂等收敛，只保留最新一把，其余转 retired，
-- 否则紧随其后的 UNIQUE KEY 会因 duplicate entry 让迁移失败、部署起不来。
-- MySQL 8 不允许在同一层 SELECT 的 WHERE 里引用窗口函数结果，故用派生表包一层；
-- UPDATE ... JOIN 派生表绕过「不能更新正在被子查询读取的同一张表」限制。
UPDATE jwks_keys j
JOIN (
    SELECT kid FROM (
        SELECT kid, ROW_NUMBER() OVER (PARTITION BY status ORDER BY created_at DESC, kid DESC) AS rn
        FROM jwks_keys WHERE status = 'active'
    ) ranked
    WHERE rn > 1
) dup ON j.kid = dup.kid
SET j.status = 'retired', j.updated_at = CURRENT_TIMESTAMP(6);

ALTER TABLE jwks_keys
    ADD COLUMN active_key TINYINT GENERATED ALWAYS AS (IF(status = 'active', 1, NULL)) STORED,
    ADD UNIQUE KEY uq_jwks_active (active_key);
