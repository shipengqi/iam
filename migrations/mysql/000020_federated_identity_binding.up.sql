-- MySQL DDL 隐式提交，所有列/索引按已存在与否分别守护，保证重复执行可恢复。
SET @c4_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'identities' AND column_name = 'source_namespace') = 0, 'ALTER TABLE identities ADD COLUMN source_namespace VARCHAR(255) NOT NULL DEFAULT ''''', 'SELECT 1');
PREPARE c4_stmt FROM @c4_sql; EXECUTE c4_stmt; DEALLOCATE PREPARE c4_stmt;
SET @c4_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'identities' AND column_name = 'status') = 0, 'ALTER TABLE identities ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT ''active''', 'SELECT 1');
PREPARE c4_stmt FROM @c4_sql; EXECUTE c4_stmt; DEALLOCATE PREPARE c4_stmt;
SET @c4_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'users' AND column_name = 'email_verified_at') = 0, 'ALTER TABLE users ADD COLUMN email_verified_at DATETIME(6) NULL', 'SELECT 1');
PREPARE c4_stmt FROM @c4_sql; EXECUTE c4_stmt; DEALLOCATE PREPARE c4_stmt;
SET @c4_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'users' AND column_name = 'phone_verified_at') = 0, 'ALTER TABLE users ADD COLUMN phone_verified_at DATETIME(6) NULL', 'SELECT 1');
PREPARE c4_stmt FROM @c4_sql; EXECUTE c4_stmt; DEALLOCATE PREPARE c4_stmt;

UPDATE identities i
JOIN identity_providers p ON i.tenant_id = p.tenant_id AND i.provider = p.key
SET i.source_namespace = CASE p.type
    WHEN 'oidc' THEN CONCAT('oidc:', COALESCE(JSON_UNQUOTE(JSON_EXTRACT(p.config, '$.oidc.issuer')), ''))
    WHEN 'saml' THEN CONCAT('saml:', COALESCE(JSON_UNQUOTE(JSON_EXTRACT(p.config, '$.saml.entity_id')), ''))
    WHEN 'ldap' THEN CONCAT('ldap:', COALESCE(JSON_UNQUOTE(JSON_EXTRACT(p.config, '$.ldap.url')), ''), '|', COALESCE(JSON_UNQUOTE(JSON_EXTRACT(p.config, '$.ldap.base_dn')), ''))
    WHEN 'cas' THEN CONCAT('cas:', COALESCE(JSON_UNQUOTE(JSON_EXTRACT(p.config, '$.cas.base_url')), ''))
    WHEN 'github' THEN CONCAT('github:', COALESCE(JSON_UNQUOTE(JSON_EXTRACT(p.config, '$.github.api_url')), 'https://api.github.com'))
    WHEN 'wechat_mp' THEN CONCAT('wechat_mp:', COALESCE(JSON_UNQUOTE(JSON_EXTRACT(p.config, '$.wechat_mp.app_id')), ''))
    WHEN 'wechat_web' THEN CONCAT('wechat_web:', COALESCE(JSON_UNQUOTE(JSON_EXTRACT(p.config, '$.wechat_web.app_id')), ''))
    WHEN 'alipay' THEN CONCAT('alipay:', COALESCE(JSON_UNQUOTE(JSON_EXTRACT(p.config, '$.alipay.app_id')), ''))
    ELSE i.provider
END
WHERE i.source_namespace = '';

SET @c4_sql = IF((SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'identities' AND index_name = 'uk_identities') > 0, 'ALTER TABLE identities DROP INDEX uk_identities', 'SELECT 1');
PREPARE c4_stmt FROM @c4_sql; EXECUTE c4_stmt; DEALLOCATE PREPARE c4_stmt;
SET @c4_sql = IF((SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'identities' AND index_name = 'idx_identities_source_subject') = 0, 'ALTER TABLE identities ADD UNIQUE INDEX idx_identities_source_subject (tenant_id, provider, source_namespace, external_id, status)', 'SELECT 1');
PREPARE c4_stmt FROM @c4_sql; EXECUTE c4_stmt; DEALLOCATE PREPARE c4_stmt;
