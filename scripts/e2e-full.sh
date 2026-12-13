#!/usr/bin/env bash
# 全栈手动 e2e：真实 PG/Redis + auth-service + admin-apiserver + 三个前端
# （管理台 / 托管页 / 第三方接入示例），用真实 OIDC 登录走
# 「管理台配置 -> 托管页生效」与「外部应用接入托管登录页」两条链路。不进 CI，手动运行。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# 独立数据库：不污染开发库，且每次运行都从干净种子开始。
export E2E_DB_DSN="${E2E_DB_DSN:-postgres://iam:iam_dev@localhost:5432/iam_e2e?sslmode=disable}"

echo "== 检查 PG/Redis 并重建 e2e 数据库 =="
# 不在这里拉镜像：本地已有容器即可（make dev）。CI 不跑本脚本。
for port in 5432 6379; do
  if ! (echo >"/dev/tcp/127.0.0.1/$port") >/dev/null 2>&1; then
    echo "port $port is closed; run 'make dev' first" >&2
    exit 1
  fi
done
docker exec -i iam-postgres psql -U iam -d postgres -v ON_ERROR_STOP=1 \
  -c 'DROP DATABASE IF EXISTS iam_e2e WITH (FORCE)' >/dev/null
docker exec -i iam-postgres psql -U iam -d postgres -v ON_ERROR_STOP=1 \
  -c 'CREATE DATABASE iam_e2e' >/dev/null
(cd "$ROOT" && go run ./packages/cli/cmd/migcontract run --root migrations --dialect postgres \
  --exec 'docker exec -i iam-postgres psql -U iam -d iam_e2e -v ON_ERROR_STOP=1 -At' \
  --ensure-table --skip-label 'skip applied migration' >/dev/null)

MFA_KEY="$(printf '01234567890123456789012345678901' | base64 | tr -d '\n')"
# 配置字段加密密钥（OIDC 私钥 / IdP 与 webhook 凭据）。本地 e2e 用固定值，
# 生产必须换成随机 32 字节；两者都必须是标准 base64 的 32 字节。
IDP_KEY="$(printf 'abcdefghijklmnopqrstuvwxyz012345' | base64 | tr -d '\n')"
EXPORT_ENV=(
  APP_ENV=dev
  DB_DSN="$E2E_DB_DSN"
  REDIS_ADDR=localhost:6379
  MQ_DRIVER=memory
  AUTH_REGION=cn-east
  PAGES_BASE_URL=http://127.0.0.1:4183
  CORS_ALLOWED_ORIGINS=http://127.0.0.1:4182,http://127.0.0.1:4183,http://127.0.0.1:4184
  MFA_ENCRYPTION_KEY="$MFA_KEY"
  IDP_ENCRYPTION_KEY="$IDP_KEY"
  WEBAUTHN_RP_ID=localhost
  WEBAUTHN_RP_ORIGINS=http://127.0.0.1:4182,http://127.0.0.1:4183
)

echo "== 启动 auth-service / admin-apiserver =="
# 先编译成二进制再启动：go run 会留下子进程，trap 杀不干净导致下次端口占用。
BIN_DIR="$(mktemp -d)"
(cd "$ROOT/apps/auth-service" && go build -o "$BIN_DIR/auth-service" ./cmd/auth-service)
(cd "$ROOT/apps/admin-apiserver" && go build -o "$BIN_DIR/admin-apiserver" ./cmd/admin-apiserver)
(
  env "${EXPORT_ENV[@]}" AUTH_ADDR=:8080 AUTH_ISSUER=http://127.0.0.1:8080 \
    AUTH_GRPC_LISTEN_ADDR=:18090 "$BIN_DIR/auth-service" >"${TMPDIR:-/tmp}/iam-e2e-auth.log" 2>&1 &
  AUTH_PID=$!
  env "${EXPORT_ENV[@]}" ADMIN_ADDR=:8081 AUTH_GRPC_TARGET=localhost:18090 \
    IAM_SEED_FILE="$ROOT/configs/seed.e2e.json" "$BIN_DIR/admin-apiserver" \
    >"${TMPDIR:-/tmp}/iam-e2e-admin.log" 2>&1 &
  ADMIN_PID=$!
  trap 'kill "$AUTH_PID" "$ADMIN_PID" 2>/dev/null || true' EXIT

  for port in 8080 8081 18090; do
    for _ in $(seq 1 60); do
      if (echo >"/dev/tcp/127.0.0.1/$port") >/dev/null 2>&1; then break; fi
      sleep 1
    done
    if ! (echo >"/dev/tcp/127.0.0.1/$port") >/dev/null 2>&1; then
      echo "service on $port did not start; see /tmp/iam-e2e-{auth,admin}.log" >&2
      exit 1
    fi
  done

  echo "== 运行全栈浏览器 e2e =="
  if [[ -n "${E2E_FULL_ARGS:-}" ]]; then
    (cd "$ROOT" && pnpm --filter @iam/console-web test:e2e:full-stack -- "$E2E_FULL_ARGS")
  else
    (cd "$ROOT" && pnpm --filter @iam/console-web test:e2e:full-stack)
  fi
  echo "全栈 e2e 通过"
)
