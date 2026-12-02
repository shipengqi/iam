#!/usr/bin/env bash
# 将本地源码同步到 ECS，在 ECS 上构建业务镜像并以 Compose 常驻。
# 用法：deploy/ecs/deploy.sh
# 需要：tar、ssh 免密别名 iam-dev-ecs；ECS 上已有 /opt/iam-dev/config/runtime.env。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SSH_CONFIG="${IAM_ECS_SSH_CONFIG:-/Users/C5406922/.ssh/iam_ecs_dev.conf}"
SSH_ALIAS="${IAM_ECS_ALIAS:-iam-dev-ecs}"
REMOTE_REPO="${IAM_ECS_REPO:-/opt/iam-dev/repo}"
REMOTE_DEPLOY="${IAM_ECS_DEPLOY:-/opt/iam-dev/ecs-test}"
PAGES_HOST="${IAM_ECS_PAGES_HOST:-iam.47.114.47.216.sslip.io}"
CONSOLE_HOST="${IAM_ECS_CONSOLE_HOST:-console.47.114.47.216.sslip.io}"

echo "[1/3] syncing source to $SSH_ALIAS:$REMOTE_REPO"
# ECS 未安装 rsync；用 tar 流同步，避免依赖额外软件包。
COPYFILE_DISABLE=1 tar -czf - -C "$REPO_ROOT" \
  --exclude '.git' \
  --exclude '.workbuddy-ai' \
  --exclude '.codegraph' \
  --exclude 'node_modules' \
  --exclude 'dist' \
  --exclude '.ignore' \
  . | ssh -F "$SSH_CONFIG" -o BatchMode=yes "$SSH_ALIAS" \
  "mkdir -p '$REMOTE_REPO' && tar -xzf - -C '$REMOTE_REPO'"

echo "[2/3] generating config, registering clients, building and starting stack"
ssh -F "$SSH_CONFIG" -o BatchMode=yes "$SSH_ALIAS" \
  "REMOTE_REPO='$REMOTE_REPO' REMOTE_DEPLOY='$REMOTE_DEPLOY' PAGES_HOST='$PAGES_HOST' CONSOLE_HOST='$CONSOLE_HOST' IAM_ECS_MIGRATE='${IAM_ECS_MIGRATE:-1}' bash -s" <<'REMOTE'
set -euo pipefail
umask 077

mkdir -p "$REMOTE_DEPLOY/certs"

# 容器内通过 Compose 网络别名访问已有基础服务；凭据沿用远端 0600 配置。
tmp_env="$(mktemp)"
grep -v -E '^(AUTH_ADDR|ADMIN_ADDR|AUTH_GRPC_LISTEN_ADDR|AUTH_GRPC_TARGET|AUTH_ISSUER|PAGES_BASE_URL|CORS_ALLOWED_ORIGINS|COOKIE_SECURE|TRUSTED_PROXIES|WEBAUTHN_RP_ID|WEBAUTHN_RP_ORIGINS|IAM_SEED_FILE|REDIS_ADDR|REDIS_URL)=' \
  /opt/iam-dev/config/runtime.env > "$tmp_env"
sed -i \
  -e 's#127\.0\.0\.1:5432#iam-dev-postgres-1:5432#g' \
  -e 's#localhost:5432#iam-dev-postgres-1:5432#g' \
  -e 's#127\.0\.0\.1:6379#iam-dev-redis-1:6379#g' \
  -e 's#localhost:6379#iam-dev-redis-1:6379#g' \
  -e 's#127\.0\.0\.1:5672#iam-dev-rabbitmq-1:5672#g' \
  -e 's#localhost:5672#iam-dev-rabbitmq-1:5672#g' \
  "$tmp_env"
cat >> "$tmp_env" <<EOF
AUTH_ADDR=:8080
ADMIN_ADDR=:8081
REDIS_ADDR=iam-dev-redis-1:6379
AUTH_GRPC_LISTEN_ADDR=:18090
AUTH_GRPC_TARGET=auth-service:18090
AUTH_ISSUER=https://$PAGES_HOST
PAGES_BASE_URL=https://$PAGES_HOST
CORS_ALLOWED_ORIGINS=https://$PAGES_HOST,https://$CONSOLE_HOST
COOKIE_SECURE=true
TRUSTED_PROXIES=
WEBAUTHN_RP_ID=$PAGES_HOST
WEBAUTHN_RP_ORIGINS=https://$PAGES_HOST
IAM_SEED_FILE=/etc/iam/seed.dev.json
EOF
install -m 600 "$tmp_env" "$REMOTE_DEPLOY/runtime.env"
rm -f "$tmp_env"

cat > "$REMOTE_DEPLOY/pages.json" <<EOF
{"tenantID":"t-bootstrap","issuer":"https://$PAGES_HOST","clientID":"pages-web"}
EOF
cat > "$REMOTE_DEPLOY/console.json" <<EOF
{"loginBase":"https://$PAGES_HOST","authBase":"https://$PAGES_HOST","adminBase":"","tenant":"t-bootstrap","clientID":"console"}
EOF
chmod 644 "$REMOTE_DEPLOY/pages.json" "$REMOTE_DEPLOY/console.json"

sed -e "s#__PAGES_HOST__#$PAGES_HOST#g" -e "s#__CONSOLE_HOST__#$CONSOLE_HOST#g" \
  "$REMOTE_REPO/deploy/ecs/nginx.conf.template" > "$REMOTE_DEPLOY/nginx.conf"
chmod 644 "$REMOTE_DEPLOY/nginx.conf"

if [ ! -s "$REMOTE_DEPLOY/certs/cert.pem" ] || [ ! -s "$REMOTE_DEPLOY/certs/key.pem" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout "$REMOTE_DEPLOY/certs/key.pem" \
    -out "$REMOTE_DEPLOY/certs/cert.pem" \
    -subj "/CN=$PAGES_HOST" \
    -addext "subjectAltName=DNS:$PAGES_HOST,DNS:$CONSOLE_HOST"
fi
chmod 600 "$REMOTE_DEPLOY/certs/key.pem"
chmod 644 "$REMOTE_DEPLOY/certs/cert.pem"

# 幂等登记测试环境回调；不改动其他客户端。
docker exec -i iam-dev-postgres-1 psql -v ON_ERROR_STOP=1 -U iam -d iam <<SQL
INSERT INTO apps (id, tenant_id, client_id, name, redirect_uris, grant_types, allowed_origins, status, client_type, token_endpoint_auth_method, scopes, resource_audiences, post_logout_redirect_uris)
VALUES ('t-bootstrap-pages-web', 't-bootstrap', 'pages-web', 'IAM 测试登录页',
        '["https://$PAGES_HOST/"]', '["authorization_code","refresh_token"]', '[]', 'active', 'public', 'none',
        '["openid","profile"]', '["iam-userinfo"]', '["https://$PAGES_HOST/"]')
ON CONFLICT (tenant_id, client_id) DO UPDATE SET
  name=EXCLUDED.name, redirect_uris=EXCLUDED.redirect_uris, grant_types=EXCLUDED.grant_types,
  client_type=EXCLUDED.client_type, token_endpoint_auth_method=EXCLUDED.token_endpoint_auth_method,
  scopes=EXCLUDED.scopes, resource_audiences=EXCLUDED.resource_audiences,
  post_logout_redirect_uris=EXCLUDED.post_logout_redirect_uris, status='active', updated_at=now();

INSERT INTO apps (id, tenant_id, client_id, name, redirect_uris, grant_types, allowed_origins, status, client_type, token_endpoint_auth_method, scopes, resource_audiences, post_logout_redirect_uris)
VALUES ('app-console', 't-bootstrap', 'console', 'IAM 管理控制台',
        '["https://$CONSOLE_HOST/"]', '["authorization_code","refresh_token"]', '[]', 'active', 'public', 'none',
        '["openid","profile"]', '["iam-userinfo","iam-admin"]', '["https://$CONSOLE_HOST/"]')
ON CONFLICT (tenant_id, client_id) DO UPDATE SET
  redirect_uris=EXCLUDED.redirect_uris, grant_types=EXCLUDED.grant_types,
  client_type=EXCLUDED.client_type, token_endpoint_auth_method=EXCLUDED.token_endpoint_auth_method,
  scopes=EXCLUDED.scopes, resource_audiences=EXCLUDED.resource_audiences,
  post_logout_redirect_uris=EXCLUDED.post_logout_redirect_uris, status='active', updated_at=now();
SQL

if [ "$IAM_ECS_MIGRATE" = "1" ]; then
  /opt/iam-dev/bin/iam-dev migrate
fi

COMPOSE_FILE="$REMOTE_REPO/deploy/ecs/docker-compose.yml"
docker compose -f "$COMPOSE_FILE" build
docker compose -f "$COMPOSE_FILE" up -d --wait --remove-orphans
docker compose -f "$COMPOSE_FILE" ps
REMOTE

echo "[3/3] smoke test from ECS loopback"
ssh -F "$SSH_CONFIG" -o BatchMode=yes "$SSH_ALIAS" \
  "PAGES_HOST='$PAGES_HOST' CONSOLE_HOST='$CONSOLE_HOST' bash -s" <<'REMOTE'
set -euo pipefail
for host in "$PAGES_HOST" "$CONSOLE_HOST"; do
  code="$(curl -k -s -o /dev/null -w '%{http_code}' --resolve "$host:443:127.0.0.1" --max-time 10 "https://$host/healthz")"
  echo "https://$host/healthz -> $code"
  [ "$code" = "200" ]
done
REMOTE

echo
echo "Pages/Login: https://$PAGES_HOST/"
echo "Console:     https://$CONSOLE_HOST/"
echo "Discovery:   https://$PAGES_HOST/.well-known/openid-configuration"
echo
echo "Note: cert is self-signed; browser will show a warning. ECS security group must allow TCP 443 from your IP."
