#!/usr/bin/env bash
# 按版本顺序执行 migrations/<dialect>/*.up.sql，已执行版本记录在 schema_migrations。
set -euo pipefail

driver="${DB_DRIVER:-postgres}"
# 容器内默认 /migrations；原生机器执行时指向仓库的 migrations 目录。
migrations_dir="${MIGRATIONS_DIR:-/migrations}"

case "$driver" in
  postgres|postgresql)
    : "${DB_DSN:?DB_DSN required}"
    psql "$DB_DSN" -v ON_ERROR_STOP=1 -c \
      "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now());"
    for file in "${migrations_dir}/postgres"/*.up.sql; do
      version="$(basename "$file" .up.sql)"
      if [ "$(psql "$DB_DSN" -tAc "SELECT 1 FROM schema_migrations WHERE version='${version}'" | tr -d ' ')" = "1" ]; then
        echo "skip applied migration ${version}"
        continue
      fi
      echo "apply ${version}"
      psql "$DB_DSN" -v ON_ERROR_STOP=1 -f "$file"
      psql "$DB_DSN" -v ON_ERROR_STOP=1 -c \
        "INSERT INTO schema_migrations(version) VALUES ('${version}');"
    done
    ;;
  mysql)
    : "${MYSQL_HOST:?MYSQL_HOST required}"
    : "${MYSQL_DATABASE:?MYSQL_DATABASE required}"
    export MYSQL_PWD="${MYSQL_PASSWORD:-}"
    mysql_args=(-h "$MYSQL_HOST" -P "${MYSQL_PORT:-3306}" -u "${MYSQL_USER:-root}" "$MYSQL_DATABASE")
    mysql "${mysql_args[@]}" -e \
      "CREATE TABLE IF NOT EXISTS schema_migrations (version VARCHAR(64) PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);"
    for file in "${migrations_dir}/mysql"/*.up.sql; do
      version="$(basename "$file" .up.sql)"
      if [ "$(mysql "${mysql_args[@]}" -N -B -e "SELECT 1 FROM schema_migrations WHERE version='${version}'")" = "1" ]; then
        echo "skip applied migration ${version}"
        continue
      fi
      echo "apply ${version}"
      mysql "${mysql_args[@]}" < "$file"
      mysql "${mysql_args[@]}" -e "INSERT INTO schema_migrations(version) VALUES ('${version}');"
    done
    ;;
  *)
    echo "unsupported DB_DRIVER: $driver" >&2
    exit 1
    ;;
esac
