-- ADR-0010：绑定键必须包含不可变的来源命名空间；旧邮箱关联不作为身份所有权。
ALTER TABLE identities ADD COLUMN IF NOT EXISTS source_namespace VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE identities ADD COLUMN IF NOT EXISTS status VARCHAR(20) NOT NULL DEFAULT 'active';
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_verified_at TIMESTAMPTZ;

-- 旧绑定按当时配置回填来源；配置是密文或缺失稳定标识时留在空命名空间，
-- 服务解析时不会命中新来源，要求显式重新绑定（fail-closed，不按邮箱恢复）。
UPDATE identities AS i
SET source_namespace = CASE p.type
    WHEN 'oidc' THEN 'oidc:' || COALESCE(p.config::jsonb -> 'oidc' ->> 'issuer', '')
    WHEN 'saml' THEN 'saml:' || COALESCE(p.config::jsonb -> 'saml' ->> 'entity_id', '')
    WHEN 'ldap' THEN 'ldap:' || COALESCE(p.config::jsonb -> 'ldap' ->> 'url', '') || '|' || COALESCE(p.config::jsonb -> 'ldap' ->> 'base_dn', '')
    WHEN 'cas' THEN 'cas:' || COALESCE(p.config::jsonb -> 'cas' ->> 'base_url', '')
    WHEN 'github' THEN 'github:' || COALESCE(p.config::jsonb -> 'github' ->> 'api_url', 'https://api.github.com')
    WHEN 'wechat_mp' THEN 'wechat_mp:' || COALESCE(p.config::jsonb -> 'wechat_mp' ->> 'app_id', '')
    WHEN 'wechat_web' THEN 'wechat_web:' || COALESCE(p.config::jsonb -> 'wechat_web' ->> 'app_id', '')
    WHEN 'alipay' THEN 'alipay:' || COALESCE(p.config::jsonb -> 'alipay' ->> 'app_id', '')
    ELSE i.provider
END
FROM identity_providers p
WHERE i.tenant_id = p.tenant_id AND i.provider = p.key AND i.source_namespace = '';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'identities'::regclass
               AND contype = 'u' AND conname = 'identities_tenant_id_provider_external_id_key') THEN
        ALTER TABLE identities DROP CONSTRAINT identities_tenant_id_provider_external_id_key;
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS idx_identities_source_subject
    ON identities (tenant_id, provider, source_namespace, external_id, status);
