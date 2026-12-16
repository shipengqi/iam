#!/usr/bin/env bash
# 将本地源码同步到 ECS，在 ECS 上构建业务镜像并以 Compose 常驻。
# 用法：deploy/ecs/deploy.sh [--services <服务列表>] [--only <服务列表>]
# 配置：默认读取 deploy/ecs/test-env.env，可用 IAM_ECS_CONFIG_FILE 指定其他文件。
# 换服务器只需复制 test-env.env.example 为 test-env.env 并修改其中值。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

CONFIG_FILE="${IAM_ECS_CONFIG_FILE:-$SCRIPT_DIR/test-env.env}"
if [ -f "$CONFIG_FILE" ]; then
  set -a
  . "$CONFIG_FILE"
  set +a
fi

usage() {
  cat <<'USAGE'
用法：deploy/ecs/deploy.sh [--services <服务列表>] [--only <服务列表>]

服务别名：pages-web|pages、auth-service|auth、admin-apiserver|admin、worker、console、proxy。
多个服务用逗号分隔；不传则为全量发布。也可在 test-env.env 中设置 IAM_ECS_SERVICES。
部分发布只同步源码并构建/重启指定容器，跳过配置重写、OAuth 登记、迁移和全量 up。
USAGE
}

CLI_SERVICES=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --services|--only)
      [ "$#" -ge 2 ] || { echo "缺少服务列表" >&2; usage >&2; exit 2; }
      CLI_SERVICES="$2"
      shift 2
      ;;
    --services=*|--only=*)
      CLI_SERVICES="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "未知参数：$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

SERVICES_INPUT="${CLI_SERVICES:-${IAM_ECS_SERVICES:-}}"
IAM_ECS_PARTIAL=0
IAM_ECS_SERVICES_CSV=""
if [ -n "$SERVICES_INPUT" ]; then
  IAM_ECS_PARTIAL=1
  declare -a SELECTED_SERVICES=()
  seen=" "
  IFS=',' read -r -a requested <<< "$SERVICES_INPUT"
  for raw in "${requested[@]}"; do
    svc="${raw//[[:space:]]/}"
    [ -n "$svc" ] || continue
    case "$svc" in
      pages|pages-web) svc="pages" ;;
      auth|auth-service) svc="auth-service" ;;
      admin|admin-apiserver) svc="admin-apiserver" ;;
      worker|console|proxy) ;;
      *)
        echo "不支持的服务：$raw" >&2
        usage >&2
        exit 2
        ;;
    esac
    if [[ "$seen" != *" $svc "* ]]; then
      seen="$seen$svc "
      SELECTED_SERVICES+=("$svc")
    fi
  done
  if [ "${#SELECTED_SERVICES[@]}" -eq 0 ]; then
    echo "服务列表为空" >&2
    usage >&2
    exit 2
  fi
  IAM_ECS_SERVICES_CSV="$(IFS=,; echo "${SELECTED_SERVICES[*]}")"
fi

SSH_CONFIG="${IAM_ECS_SSH_CONFIG:-$HOME/.ssh/iam_ecs_dev.conf}"
SSH_ALIAS="${IAM_ECS_SSH_ALIAS:-${IAM_ECS_ALIAS:-iam-dev-ecs}}"
REMOTE_REPO="${IAM_ECS_REMOTE_REPO:-/opt/iam-dev/repo}"
REMOTE_DEPLOY="${IAM_ECS_REMOTE_DEPLOY:-/opt/iam-dev/ecs-test}"
CONFIG_ROOT="${IAM_ECS_CONFIG_ROOT:-/opt/iam-dev/config}"
SEED_FILE="${IAM_ECS_SEED_FILE:-$CONFIG_ROOT/seed.dev.json}"
PAGES_HOST="${IAM_ECS_PAGES_HOST:-}"
CONSOLE_HOST="${IAM_ECS_CONSOLE_HOST:-}"
HTTPS_PORT="${IAM_ECS_HTTPS_PORT:-443}"
NETWORK="${IAM_ECS_NETWORK:-iam-dev_default}"
DB_HOST="${IAM_ECS_DB_HOST:-iam-dev-postgres-1}"
DB_USER="${IAM_ECS_DB_USER:-iam}"
DB_NAME="${IAM_ECS_DB_NAME:-iam}"
REDIS_HOST="${IAM_ECS_REDIS_HOST:-iam-dev-redis-1}"
RABBITMQ_HOST="${IAM_ECS_RABBITMQ_HOST:-iam-dev-rabbitmq-1}"
TENANT="${IAM_ECS_TENANT:-t-bootstrap}"
PAGES_CLIENT_ID="${IAM_ECS_PAGES_CLIENT_ID:-pages-web}"
CONSOLE_CLIENT_ID="${IAM_ECS_CONSOLE_CLIENT_ID:-console}"
MIGRATE="${IAM_ECS_MIGRATE:-1}"
VERIFY_BOOTSTRAP="${IAM_ECS_VERIFY_BOOTSTRAP:-1}"

if [ -z "$PAGES_HOST" ] || [ -z "$CONSOLE_HOST" ]; then
  echo "IAM_ECS_PAGES_HOST 与 IAM_ECS_CONSOLE_HOST 必须设置（deploy/ecs/test-env.env 或环境变量）" >&2
  usage >&2
  exit 2
fi

# 部署脚本会把配置写进 env/SQL/JSON 与远端 shell 命令；入口值先做字符集校验，
# 再在具体边界做转义，避免引号或换行破坏生成物。
validate_host() {
  case "$1" in
    ""|*[!A-Za-z0-9.-]*) echo "非法主机名：$1" >&2; exit 2 ;;
  esac
}
validate_ident() {
  case "$1" in
    ""|*[!A-Za-z0-9._-]*) echo "非法标识：$1" >&2; exit 2 ;;
  esac
}
validate_port() {
  case "$1" in
    ""|*[!0-9]*) echo "非法端口：$1" >&2; exit 2 ;;
  esac
}
validate_host "$PAGES_HOST"
validate_host "$CONSOLE_HOST"
validate_port "$HTTPS_PORT"
validate_ident "$TENANT"
validate_ident "$PAGES_CLIENT_ID"
validate_ident "$CONSOLE_CLIENT_ID"
validate_ident "$DB_USER"
validate_ident "$DB_NAME"
validate_ident "$NETWORK"
validate_ident "$DB_HOST"
validate_ident "$REDIS_HOST"
validate_ident "$RABBITMQ_HOST"

# 将值安全地嵌入 ssh 远端命令的 env 参数。
shell_quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\''/g")"
}

# One URL helper for the local CLI output and the values passed to the remote
# shell; the remote heredoc intentionally does not redefine it.
external_url() {
  if [ "$HTTPS_PORT" = "443" ]; then
    echo "https://$1"
  else
    echo "https://$1:$HTTPS_PORT"
  fi
}
PAGES_URL="$(external_url "$PAGES_HOST")"
CONSOLE_URL="$(external_url "$CONSOLE_HOST")"

echo "[1/3] syncing source to $SSH_ALIAS:$REMOTE_REPO"
# ECS 未安装 rsync；用 tar 流同步到 staging 目录，再原地替换源码内容。
# 必须保留 repo 及所有子目录的 inode：postgres 以 bind mount 挂载
# repo/migrations/postgres，替换目录（甚至只删除该子目录）都会让挂载指向
# 已删除的 inode，新增迁移 SQL 因而永远看不到。所以只删文件/链接再覆盖，
# 不删目录；残留的空目录不会让构建失败（旧 demo 源文件才会）。
REMOTE_STAGE="${REMOTE_REPO}.stage"
COPYFILE_DISABLE=1 tar -czf - -C "$REPO_ROOT" \
  --exclude '.git' \
  --exclude '.workbuddy-ai' \
  --exclude '.codegraph' \
  --exclude 'node_modules' \
  --exclude 'dist' \
  --exclude '.ignore' \
  --exclude '.env' \
  --exclude '.env.*' \
  --exclude '*.env' \
  --exclude 'deploy/ecs/test-env.env' \
  --exclude 'deploy/ecs/test-env.env.*' \
  . | ssh -F "$SSH_CONFIG" -o BatchMode=yes "$SSH_ALIAS" \
  "set -e; rm -rf $(shell_quote "$REMOTE_STAGE"); mkdir -p $(shell_quote "$REMOTE_STAGE") $(shell_quote "$REMOTE_REPO"); tar -xzf - -C $(shell_quote "$REMOTE_STAGE"); find $(shell_quote "$REMOTE_REPO") -depth \( -type f -o -type l \) -delete; cp -a $(shell_quote "$REMOTE_STAGE")/. $(shell_quote "$REMOTE_REPO")/; rm -rf $(shell_quote "$REMOTE_STAGE")"

if [ "$IAM_ECS_PARTIAL" = "1" ]; then
  echo "[2/3] building and starting selected services: $IAM_ECS_SERVICES_CSV"
else
  echo "[2/3] generating config, registering clients, building and starting stack"
fi
ssh -F "$SSH_CONFIG" -o BatchMode=yes "$SSH_ALIAS" \
  "env \
  IAM_ECS_PARTIAL=$(shell_quote "$IAM_ECS_PARTIAL") \
  IAM_ECS_SERVICES_CSV=$(shell_quote "$IAM_ECS_SERVICES_CSV") \
  IAM_ECS_REMOTE_REPO=$(shell_quote "$REMOTE_REPO") \
  IAM_ECS_REMOTE_DEPLOY=$(shell_quote "$REMOTE_DEPLOY") \
  IAM_ECS_CONFIG_ROOT=$(shell_quote "$CONFIG_ROOT") \
  IAM_ECS_SEED_FILE=$(shell_quote "$SEED_FILE") \
  IAM_ECS_PAGES_HOST=$(shell_quote "$PAGES_HOST") \
  IAM_ECS_CONSOLE_HOST=$(shell_quote "$CONSOLE_HOST") \
  IAM_ECS_HTTPS_PORT=$(shell_quote "$HTTPS_PORT") \
  IAM_ECS_NETWORK=$(shell_quote "$NETWORK") \
  IAM_ECS_DB_HOST=$(shell_quote "$DB_HOST") \
  IAM_ECS_DB_USER=$(shell_quote "$DB_USER") \
  IAM_ECS_DB_NAME=$(shell_quote "$DB_NAME") \
  IAM_ECS_REDIS_HOST=$(shell_quote "$REDIS_HOST") \
  IAM_ECS_RABBITMQ_HOST=$(shell_quote "$RABBITMQ_HOST") \
  IAM_ECS_TENANT=$(shell_quote "$TENANT") \
  IAM_ECS_PAGES_CLIENT_ID=$(shell_quote "$PAGES_CLIENT_ID") \
  IAM_ECS_CONSOLE_CLIENT_ID=$(shell_quote "$CONSOLE_CLIENT_ID") \
  IAM_ECS_MIGRATE=$(shell_quote "$MIGRATE") \
  IAM_ECS_PAGES_URL=$(shell_quote "$PAGES_URL") \
  IAM_ECS_CONSOLE_URL=$(shell_quote "$CONSOLE_URL") \
  bash -s" <<'REMOTE'
set -euo pipefail
umask 077

REMOTE_REPO="$IAM_ECS_REMOTE_REPO"
REMOTE_DEPLOY="$IAM_ECS_REMOTE_DEPLOY"
CONFIG_ROOT="$IAM_ECS_CONFIG_ROOT"
SEED_FILE="$IAM_ECS_SEED_FILE"
PAGES_HOST="$IAM_ECS_PAGES_HOST"
CONSOLE_HOST="$IAM_ECS_CONSOLE_HOST"
HTTPS_PORT="$IAM_ECS_HTTPS_PORT"
NETWORK="$IAM_ECS_NETWORK"
DB_HOST="$IAM_ECS_DB_HOST"
DB_USER="$IAM_ECS_DB_USER"
DB_NAME="$IAM_ECS_DB_NAME"
REDIS_HOST="$IAM_ECS_REDIS_HOST"
RABBITMQ_HOST="$IAM_ECS_RABBITMQ_HOST"
TENANT="$IAM_ECS_TENANT"
PAGES_CLIENT_ID="$IAM_ECS_PAGES_CLIENT_ID"
CONSOLE_CLIENT_ID="$IAM_ECS_CONSOLE_CLIENT_ID"
MIGRATE="$IAM_ECS_MIGRATE"
PARTIAL="$IAM_ECS_PARTIAL"
SERVICES_CSV="$IAM_ECS_SERVICES_CSV"
# Computed locally by external_url() and passed over SSH; no second definition.
PAGES_URL="$IAM_ECS_PAGES_URL"
CONSOLE_URL="$IAM_ECS_CONSOLE_URL"
COMPOSE_FILE="$REMOTE_REPO/deploy/ecs/docker-compose.yml"

# 部分发布不重写配置、不登记 OAuth 客户端、不执行迁移。
if [ "$PARTIAL" != "1" ]; then
mkdir -p "$REMOTE_DEPLOY/certs"

# 边缘代理与业务容器位于同一个 Docker 网络。TRUSTED_PROXIES 使用该网络的
# IPv4 网段，Gin 才会信任代理覆盖后的 X-Forwarded-For，同时拒绝客户端伪造头；
# 留空会让所有请求的 ClientIP 退化成代理容器 IP，触发全局限流与错误审计 IP。
PROXY_SUBNET="$(docker network inspect "$NETWORK" --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | tr ' ' '\n' | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\// {print; exit}')"
if [ -z "$PROXY_SUBNET" ]; then
  echo "cannot determine IPv4 subnet for Docker network $NETWORK" >&2
  exit 1
fi

# 容器内通过可配置的基础设施容器名访问已有服务；凭据沿用远端 0600 配置。
tmp_env="$(mktemp)"
# BEGIN deploycontract-generated blacklist
grep -v -E '^(ADMIN_ADDR|AUTH_ADDR|AUTH_GRPC_LISTEN_ADDR|AUTH_GRPC_TARGET|AUTH_ISSUER|COOKIE_SECURE|CORS_ALLOWED_ORIGINS|HIBP_BASE_URL|IAM_SEED_FILE|PAGES_BASE_URL|PASSWORD_HASH_ALGORITHM|PASSWORD_HASH_ARGON2_MEMORY_KIB|PASSWORD_HASH_ARGON2_THREADS|PASSWORD_HASH_ARGON2_TIME|PASSWORD_HASH_BCRYPT_COST|PASSWORD_LEAK_MODE|PASSWORD_LEAK_TIMEOUT_MS|REDIS_ADDR|REDIS_URL|TRUSTED_PROXIES|WEBAUTHN_RP_ID|WEBAUTHN_RP_ORIGINS)=' \
  "$CONFIG_ROOT/runtime.env" > "$tmp_env" || true
# END deploycontract-generated blacklist
sed -i \
  -e "s#127\.0\.0\.1:5432#$DB_HOST:5432#g" \
  -e "s#localhost:5432#$DB_HOST:5432#g" \
  -e "s#127\.0\.0\.1:6379#$REDIS_HOST:6379#g" \
  -e "s#localhost:6379#$REDIS_HOST:6379#g" \
  -e "s#127\.0\.0\.1:5672#$RABBITMQ_HOST:5672#g" \
  -e "s#localhost:5672#$RABBITMQ_HOST:5672#g" \
  "$tmp_env"
cat >> "$tmp_env" <<EOF
# BEGIN deploycontract-generated runtime.env
ADMIN_ADDR=:8081
AUTH_ADDR=:8080
AUTH_GRPC_LISTEN_ADDR=:18090
AUTH_GRPC_TARGET=auth-service:18090
AUTH_ISSUER=$PAGES_URL
COOKIE_SECURE=true
CORS_ALLOWED_ORIGINS=$PAGES_URL,$CONSOLE_URL
HIBP_BASE_URL=
PAGES_BASE_URL=$PAGES_URL
PASSWORD_HASH_ALGORITHM=
PASSWORD_HASH_ARGON2_MEMORY_KIB=
PASSWORD_HASH_ARGON2_THREADS=
PASSWORD_HASH_ARGON2_TIME=
PASSWORD_HASH_BCRYPT_COST=
PASSWORD_LEAK_MODE=
PASSWORD_LEAK_TIMEOUT_MS=
REDIS_ADDR=$REDIS_HOST:6379
TRUSTED_PROXIES=$PROXY_SUBNET
WEBAUTHN_RP_ID=$PAGES_HOST
WEBAUTHN_RP_ORIGINS=$PAGES_URL
# END deploycontract-generated runtime.env
EOF
install -m 600 "$tmp_env" "$REMOTE_DEPLOY/runtime.env"
rm -f "$tmp_env"

# 静态前端的运行配置与镜像解耦；换域名只改这个文件并重启容器。
cat > "$REMOTE_DEPLOY/frontend.env" <<EOF
# BEGIN deploycontract-generated frontend.env
ADMIN_UPSTREAM=http://admin-apiserver:8081
AUTH_UPSTREAM=http://auth-service:8080
CONSOLE_ADMIN_BASE=
CONSOLE_AUTH_BASE=$PAGES_URL
CONSOLE_CLIENT_ID=$CONSOLE_CLIENT_ID
CONSOLE_LOGIN_BASE=$PAGES_URL
CONSOLE_TENANT=$TENANT
EXTERNAL_SCHEME=https
PAGES_CLIENT_ID=$PAGES_CLIENT_ID
PAGES_ISSUER=$PAGES_URL
PAGES_TENANT_ID=$TENANT
TRUSTED_PROXIES=$PROXY_SUBNET
# END deploycontract-generated frontend.env
EOF
chmod 600 "$REMOTE_DEPLOY/frontend.env"

# JSON 用 Python 的 json.dumps 生成，避免配置值里的引号/反斜杠破坏结构。
python3 - "$TENANT" "$PAGES_URL" "$PAGES_CLIENT_ID" > "$REMOTE_DEPLOY/pages.json" <<'PY'
import json, sys
tenant, url, client = sys.argv[1], sys.argv[2], sys.argv[3]
print(json.dumps({"tenantID": tenant, "issuer": url, "clientID": client}))
PY
python3 - "$TENANT" "$PAGES_URL" "$CONSOLE_CLIENT_ID" > "$REMOTE_DEPLOY/console.json" <<'PY'
import json, sys
tenant, url, client = sys.argv[1], sys.argv[2], sys.argv[3]
print(json.dumps({"loginBase": url, "authBase": url, "adminBase": "", "tenant": tenant, "clientID": client}))
PY
chmod 644 "$REMOTE_DEPLOY/pages.json" "$REMOTE_DEPLOY/console.json"

sed -e "s#__PAGES_HOST__#$PAGES_HOST#g" -e "s#__CONSOLE_HOST__#$CONSOLE_HOST#g" \
  "$REMOTE_REPO/deploy/ecs/nginx.conf.template" > "$REMOTE_DEPLOY/nginx.conf"
chmod 644 "$REMOTE_DEPLOY/nginx.conf"

# 证书缺失或域名变化时重新签发，保证 SAN 与当前 issuer 匹配。
needs_cert=0
if [ ! -s "$REMOTE_DEPLOY/certs/cert.pem" ] || [ ! -s "$REMOTE_DEPLOY/certs/key.pem" ]; then
  needs_cert=1
elif ! openssl x509 -in "$REMOTE_DEPLOY/certs/cert.pem" -noout -checkend 2592000 >/dev/null; then
  # 30 天内到期就重签，避免部署后证书在无人操作时过期。
  needs_cert=1
elif ! openssl x509 -in "$REMOTE_DEPLOY/certs/cert.pem" -noout -text | grep -qF "$PAGES_HOST"; then
  needs_cert=1
elif ! openssl x509 -in "$REMOTE_DEPLOY/certs/cert.pem" -noout -text | grep -qF "$CONSOLE_HOST"; then
  needs_cert=1
fi
if [ "$needs_cert" = "1" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout "$REMOTE_DEPLOY/certs/key.pem" \
    -out "$REMOTE_DEPLOY/certs/cert.pem" \
    -subj "/CN=$PAGES_HOST" \
    -addext "subjectAltName=DNS:$PAGES_HOST,DNS:$CONSOLE_HOST"
fi
chmod 600 "$REMOTE_DEPLOY/certs/key.pem"
chmod 644 "$REMOTE_DEPLOY/certs/cert.pem"

# 幂等登记测试环境回调；不改动其他客户端。
# Schema and tenant must exist before any client registration. The initializer
# exits before connecting to auth-service, so first deployment has no cycle.
export IAM_ECS_DEPLOY="$REMOTE_DEPLOY"
export IAM_ECS_SEED_FILE="$SEED_FILE"
export IAM_ECS_NETWORK="$NETWORK"
export IAM_ECS_HTTPS_PORT="$HTTPS_PORT"
if [ "$MIGRATE" = "1" ]; then
  docker compose -f "$COMPOSE_FILE" --profile migrate build migrate
  docker compose -f "$COMPOSE_FILE" --profile migrate run --rm --no-deps migrate < /dev/null
fi
docker compose -f "$COMPOSE_FILE" build admin-apiserver
# 一次性初始化容器临时以 root 读取宿主机 0600 种子文件；常驻服务均以镜像内非 root 用户运行。
docker compose -f "$COMPOSE_FILE" run --rm --no-deps \
  --user 0:0 \
  -v "$SEED_FILE:/etc/iam/seed.dev.json:ro" \
  -e IAM_SEED_FILE=/etc/iam/seed.dev.json \
  admin-apiserver --initialize-only < /dev/null

docker exec -i "$DB_HOST" psql -v ON_ERROR_STOP=1 \
  -v tenant="$TENANT" \
  -v pages_url="$PAGES_URL" \
  -v pages_client_id="$PAGES_CLIENT_ID" \
  -v console_url="$CONSOLE_URL" \
  -v console_client_id="$CONSOLE_CLIENT_ID" \
  -U "$DB_USER" -d "$DB_NAME" <<SQL
-- BEGIN deploycontract-generated registration
INSERT INTO apps (id, tenant_id, client_id, name, redirect_uris, grant_types, allowed_origins, status, client_type, token_endpoint_auth_method, scopes, resource_audiences, post_logout_redirect_uris, is_builtin)
VALUES (:'tenant' || '-pages-web', :'tenant', :'pages_client_id', 'IAM 测试登录页',
        ('["' || :'pages_url' || '/"]')::jsonb, '["authorization_code","refresh_token"]', '[]', 'active', 'public', 'none',
        '["openid","profile"]', '["iam-userinfo"]', ('["' || :'pages_url' || '/"]')::jsonb, 'true')
ON CONFLICT (tenant_id, client_id) DO UPDATE SET
  name=EXCLUDED.name, redirect_uris=EXCLUDED.redirect_uris, grant_types=EXCLUDED.grant_types, client_type=EXCLUDED.client_type, token_endpoint_auth_method=EXCLUDED.token_endpoint_auth_method, scopes=EXCLUDED.scopes, resource_audiences=EXCLUDED.resource_audiences, post_logout_redirect_uris=EXCLUDED.post_logout_redirect_uris, is_builtin=EXCLUDED.is_builtin, status='active', updated_at=now();
INSERT INTO apps (id, tenant_id, client_id, name, redirect_uris, grant_types, allowed_origins, status, client_type, token_endpoint_auth_method, scopes, resource_audiences, post_logout_redirect_uris, is_builtin)
VALUES (:'tenant' || '-console', :'tenant', :'console_client_id', 'IAM 管理控制台',
        ('["' || :'console_url' || '/"]')::jsonb, '["authorization_code","refresh_token"]', '[]', 'active', 'public', 'none',
        '["openid","profile"]', '["iam-userinfo","iam-admin"]', ('["' || :'console_url' || '/"]')::jsonb, 'true')
ON CONFLICT (tenant_id, client_id) DO UPDATE SET
  redirect_uris=EXCLUDED.redirect_uris, grant_types=EXCLUDED.grant_types, client_type=EXCLUDED.client_type, token_endpoint_auth_method=EXCLUDED.token_endpoint_auth_method, scopes=EXCLUDED.scopes, resource_audiences=EXCLUDED.resource_audiences, post_logout_redirect_uris=EXCLUDED.post_logout_redirect_uris, is_builtin=EXCLUDED.is_builtin, status='active', updated_at=now();
-- END deploycontract-generated registration
SQL

fi

if [ "$PARTIAL" = "1" ]; then
  IFS=',' read -r -a TARGET_SERVICES <<< "$SERVICES_CSV"
  echo "partial build: ${TARGET_SERVICES[*]}"
  docker compose -f "$COMPOSE_FILE" build "${TARGET_SERVICES[@]}"
  docker compose -f "$COMPOSE_FILE" up -d --wait --no-deps "${TARGET_SERVICES[@]}"
  # 重建会改变容器 IP；代理在启动时解析 upstream DNS，不重载会继续指向旧 IP。
  if [ -n "$(docker compose -f "$COMPOSE_FILE" ps -q proxy)" ]; then
    docker compose -f "$COMPOSE_FILE" exec -T proxy nginx -s reload < /dev/null >/dev/null
  fi
  docker compose -f "$COMPOSE_FILE" ps "${TARGET_SERVICES[@]}"
else
  docker compose -f "$COMPOSE_FILE" build
  docker compose -f "$COMPOSE_FILE" up -d --wait --remove-orphans
  # /opt/iam-dev/ecs-test/nginx.conf 是 bind mount，配置变化不会自动重载。
  if [ -n "$(docker compose -f "$COMPOSE_FILE" ps -q proxy)" ]; then
    docker compose -f "$COMPOSE_FILE" exec -T proxy nginx -s reload < /dev/null >/dev/null
  fi
  docker compose -f "$COMPOSE_FILE" ps
fi
REMOTE

echo "[3/3] smoke test from ECS loopback"
ssh -F "$SSH_CONFIG" -o BatchMode=yes "$SSH_ALIAS" \
  "PAGES_HOST='$PAGES_HOST' CONSOLE_HOST='$CONSOLE_HOST' HTTPS_PORT='$HTTPS_PORT' REMOTE_REPO='$REMOTE_REPO' DB_HOST='$DB_HOST' NETWORK='$NETWORK' VERIFY_BOOTSTRAP='$VERIFY_BOOTSTRAP' bash -s" <<'REMOTE'
set -euo pipefail
for host in "$PAGES_HOST" "$CONSOLE_HOST"; do
  code="$(curl -k -s -o /dev/null -w '%{http_code}' --resolve "$host:$HTTPS_PORT:127.0.0.1" --max-time 10 "https://$host:$HTTPS_PORT/healthz")"
  echo "https://$host:$HTTPS_PORT/healthz -> $code"
  [ "$code" = "200" ]
done
discovery="$(curl -k -s -o /dev/null -w '%{http_code}' --resolve "$PAGES_HOST:$HTTPS_PORT:127.0.0.1" --max-time 10 "https://$PAGES_HOST:$HTTPS_PORT/.well-known/openid-configuration")"
echo "https://$PAGES_HOST:$HTTPS_PORT/.well-known/openid-configuration -> $discovery"
[ "$discovery" = "200" ]
if [ "$VERIFY_BOOTSTRAP" = "1" ]; then
  python3 "$REMOTE_REPO/scripts/check-bootstrap-chain.py" --repo "$REMOTE_REPO" --postgres "$DB_HOST" --network "$NETWORK" --go-tests
fi
REMOTE

echo
echo "Config:      $CONFIG_FILE"
echo "Pages/Login: $PAGES_URL/"
echo "Console:     $CONSOLE_URL/"
echo "Discovery:   $PAGES_URL/.well-known/openid-configuration"
echo
echo "Note: cert is self-signed; browser will show a warning. ECS security group must allow TCP $HTTPS_PORT."
