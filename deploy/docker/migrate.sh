#!/usr/bin/env bash
# 按版本顺序执行 migrations/<dialect>/*.up.sql，已执行版本记录在 schema_migrations。
# 顺序、幂等与失败恢复语义由 packages/go/platform/migrate 拥有；本脚本只提供 DB 端口。
set -euo pipefail

driver="${DB_DRIVER:-postgres}"
# 容器内默认 /migrations；原生机器执行时指向仓库的 migrations 目录。
migrations_dir="${MIGRATIONS_DIR:-/migrations}"
migration_bin="${MIGCONTRACT_BIN:-migcontract}"

case "$driver" in
  postgres|postgresql)
    : "${DB_DSN:?DB_DSN required}"
    export DB_DSN
    exec_cmd='psql "$DB_DSN" -v ON_ERROR_STOP=1 -At'
    ;;
  mysql)
    : "${MYSQL_HOST:?MYSQL_HOST required}"
    : "${MYSQL_DATABASE:?MYSQL_DATABASE required}"
    export MYSQL_HOST MYSQL_DATABASE MYSQL_PWD="${MYSQL_PASSWORD:-}"
    export MYSQL_PORT="${MYSQL_PORT:-3306}" MYSQL_USER="${MYSQL_USER:-root}"
    exec_cmd='mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" -N -B --unbuffered "$MYSQL_DATABASE"'
    # --unbuffered: the lock session reads each reply before sending the next
    # statement, and the client would otherwise hold results until EOF.
    ;;
  *)
    echo "unsupported DB_DRIVER: $driver" >&2
    exit 1
    ;;
esac

"$migration_bin" run --root "$migrations_dir" --dialect "$driver" \
  --exec "$exec_cmd" --ensure-table --skip-label 'skip applied migration'
