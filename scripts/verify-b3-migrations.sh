#!/usr/bin/env bash
# Only disposable databases; real development volumes are never reset.
set -euo pipefail
umask 077
driver=${1:?postgres or mysql}
evidence=${2:?evidence directory}
[[ "$driver" = postgres || "$driver" = mysql ]] || exit 2
mkdir -p "$evidence"
database=iam_b3_migration
root=$(cd "$(dirname "$0")/.." && pwd)
export database
# Ordering, idempotency and recovery are owned by platform/migrate.
migration_bin="${MIGCONTRACT_BIN:-migcontract}"
command -v "$migration_bin" >/dev/null 2>&1 || { echo 'migcontract required (set MIGCONTRACT_BIN)' >&2; exit 2; }
migration_exec='docker exec -i iam-dev-postgres-1 psql -U iam -d "$database" -v ON_ERROR_STOP=1 -At'
if [[ "$driver" = mysql ]];then
 migration_exec="docker exec -i iam-dev-mysql-1 sh -c 'MYSQL_PWD=\"\$MYSQL_ROOT_PASSWORD\" exec mysql -uroot --batch --raw --skip-column-names --unbuffered \"\$1\"' sh \"\$database\""
fi
sql(){
 if [[ "$driver" = postgres ]];then docker exec -i iam-dev-postgres-1 psql -U iam -d "$database" -v ON_ERROR_STOP=1 -At
 else docker exec -i iam-dev-mysql-1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot --batch --raw --skip-column-names "$1"' sh "$database";fi
}
query(){ printf '%s\n' "$1" | sql; }
reset_database(){
 if [[ "$driver" = postgres ]];then docker exec iam-dev-postgres-1 dropdb -U iam --if-exists "$database";docker exec iam-dev-postgres-1 createdb -U iam "$database"
 else docker exec iam-dev-mysql-1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot -e "DROP DATABASE IF EXISTS iam_b3_migration; CREATE DATABASE iam_b3_migration CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"';fi
}
apply(){
 local mode=$1 max=0
 # Baseline stops before 000018; "all" has no upper bound.
 [[ "$mode" != baseline ]] || max=17
 "$migration_bin" run --root "$root/migrations" --dialect "$driver" --max "$max" --exec "$migration_exec"
}
baseline(){ reset_database;query 'CREATE TABLE schema_migrations(version VARCHAR(100) PRIMARY KEY);';apply baseline;}
assert_value(){ local actual;actual=$(query "$2");[[ "$actual" = "$3" ]] || { printf 'FAIL %s: %s expected %s\n' "$1" "$actual" "$3";exit 1; };printf 'PASS %s\n' "$1"; }
baseline > "$evidence/$driver-baseline.log" 2>&1
query "INSERT INTO tenants(id,code,name,auth_policy,password_policy,login_policy) VALUES ('b3','b3','B3','{}','{}','{}');"
if [[ "$driver" = postgres ]];then docker exec iam-dev-postgres-1 pg_dump -U iam -Fc -d "$database" > "$evidence/$driver-fixture.dump"
else docker exec iam-dev-mysql-1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump -uroot --single-transaction --no-tablespaces iam_b3_migration' > "$evidence/$driver-fixture.sql";fi
# Force a late DDL failure to exercise PG rollback / MySQL restore recovery.
query 'CREATE TABLE operation_records(collision INTEGER);'
if apply all > "$evidence/$driver-expected-failure.log" 2>&1;then echo 'FAIL collision migration accepted';exit 1;fi
assert_value 'failed migration version not committed' "SELECT count(*) FROM schema_migrations WHERE version='000018_transactional_policy';" 0
if [[ "$driver" = postgres ]];then assert_value 'PostgreSQL DDL rolled back' "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='outbox_events';" 0;fi
reset_database
if [[ "$driver" = postgres ]];then docker exec -i iam-dev-postgres-1 pg_restore -U iam -d "$database" --exit-on-error < "$evidence/$driver-fixture.dump"
else sql < "$evidence/$driver-fixture.sql";fi
apply all > "$evidence/$driver-upgrade.log" 2>&1
assert_value 'existing tenant preserved' "SELECT count(*) FROM tenants WHERE id='b3';" 1
assert_value 'outbox empty' 'SELECT count(*) FROM outbox_events;' 0
assert_value 'operations empty' 'SELECT count(*) FROM operation_records;' 0
apply all > "$evidence/$driver-second-run.log" 2>&1
printf 'PASS repeat skips committed migrations\n'
if sql < "$root/migrations/$driver/000018_transactional_policy.down.sql" > "$evidence/$driver-down-refused.log" 2>&1;then echo 'FAIL insecure downgrade accepted';exit 1;fi
baseline > "$evidence/$driver-clean-baseline.log" 2>&1
apply all > "$evidence/$driver-clean-init.log" 2>&1
printf 'PASS empty database initialization\n'
query 'SELECT version FROM schema_migrations ORDER BY version;'
