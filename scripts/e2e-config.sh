#!/usr/bin/env bash
# 跨应用「管理台配置 -> 公开端点生效」真库 e2e（无浏览器）。
# 前置：PG/Redis 已启动且 migrations 已应用（见 docs/README.md 的 E2E 章节）。
# 两个 Go 测试通过同一个 E2E_CONFIG_TENANT 串成链路：管理端写入 -> 公开端点读取。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export E2E_DB_DSN="${E2E_DB_DSN:-postgres://iam:iam_dev@localhost:5432/iam?sslmode=disable}"
export E2E_CONFIG_TENANT="${E2E_CONFIG_TENANT:-t-e2e-config-effect}"

echo "== 管理端写：策略 + 品牌草稿 + 发布 =="
(cd "$ROOT/apps/admin-apiserver" && E2E_CONFIG_KEEP=1 go test ./internal/handler -run '^TestConfigEffectWrite$' -v)

echo "== 公开端点读：策略投影 + 草稿不可见 + 版本对账 + fail-closed =="
(cd "$ROOT/apps/auth-service" && go test ./internal/handler -run '^TestConfigEffectRead$' -v)

echo "配置生效链路 e2e 通过"
