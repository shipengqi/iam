-- 内置应用标记：由部署/种子登记的系统客户端不能删除或停用。
-- 存量按部署契约保留的 client_id 回填；管理端注册接口不能自报内置。
ALTER TABLE apps ADD COLUMN IF NOT EXISTS is_builtin BOOLEAN NOT NULL DEFAULT false;

UPDATE apps SET is_builtin = true
WHERE client_id IN ('console', 'pages-web');
