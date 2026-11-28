#!/usr/bin/env bash
# M3 E2E：需要本机 PG + Redis 且已执行 000001~000008 迁移。
# 覆盖 WebAuthn、OIDC 联邦、微信/支付宝社交登录（本地模拟授权端点 + 真实 PG/Redis）、
# 标准 SCIM 2.0；SCIM 部分使用 RFC 7644 断言：externalId/meta/ETag/PUT/$ref/嵌套成员。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export E2E_DB_DSN="${E2E_DB_DSN:-postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable}"
export E2E_REDIS_ADDR="${E2E_REDIS_ADDR:-localhost:6379}"

cd "$ROOT/apps/auth-service"
go test ./internal/webauthn ./internal/federation -run TestE2E -v

cd "$ROOT/apps/admin-apiserver"
go test ./internal/scim -run TestE2E -v
