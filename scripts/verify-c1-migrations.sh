#!/usr/bin/env bash
# Only disposable databases; real development volumes are never reset.
set -euo pipefail
umask 077
driver=${1:?postgres or mysql}
evidence=${2:?evidence directory}
[[ "$driver" = postgres || "$driver" = mysql ]] || exit 2
mkdir -p "$evidence"
database=iam_c1_migration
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
 else docker exec iam-dev-mysql-1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot -e "DROP DATABASE IF EXISTS iam_c1_migration; CREATE DATABASE iam_c1_migration CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"';fi
}
apply(){
 local mode=$1 max=0
 # Baseline stops before 000019; "all" has no upper bound.
 [[ "$mode" != baseline ]] || max=18
 "$migration_bin" run --root "$root/migrations" --dialect "$driver" --max "$max" --exec "$migration_exec"
}
baseline(){ reset_database;query 'CREATE TABLE schema_migrations(version VARCHAR(100) PRIMARY KEY);';apply baseline;}
assert_value(){ local actual;actual=$(query "$2");[[ "$actual" = "$3" ]] || { printf 'FAIL %s: %s expected %s\n' "$1" "$actual" "$3";exit 1; };printf 'PASS %s\n' "$1"; }
baseline > "$evidence/$driver-baseline.log" 2>&1
query "INSERT INTO tenants(id,code,name,auth_policy,password_policy,login_policy) VALUES ('c1','c1','C1','{}','{}','{}');"
query "INSERT INTO apps(id,tenant_id,client_id,name,secret_hash,redirect_uris,grant_types,allowed_origins) VALUES ('c1-public','c1','public','public','','[]','[\"authorization_code\"]','[]'),('c1-confidential','c1','confidential','confidential','existing-hash','[]','[\"authorization_code\"]','[]');"
if [[ "$driver" = postgres ]];then docker exec iam-dev-postgres-1 pg_dump -U iam -Fc -d "$database" > "$evidence/$driver-fixture.dump"
else docker exec iam-dev-mysql-1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump -uroot --single-transaction --no-tablespaces iam_c1_migration' > "$evidence/$driver-fixture.sql";fi
# Force a late DDL failure to exercise PG rollback / MySQL restore recovery.
if [[ "$driver" = postgres ]];then
 query "CREATE FUNCTION c1_reject() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''C1 late fault''; END'; CREATE TRIGGER c1_reject BEFORE UPDATE ON apps FOR EACH ROW EXECUTE FUNCTION c1_reject();"
else
 query "CREATE TRIGGER c1_reject BEFORE UPDATE ON apps FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='C1 late fault';"
fi
if apply all > "$evidence/$driver-expected-failure.log" 2>&1;then echo 'FAIL collision migration accepted';exit 1;fi
assert_value 'failed migration version not committed' "SELECT count(*) FROM schema_migrations WHERE version='000019_oidc_client_policy';" 0
if [[ "$driver" = postgres ]];then assert_value 'PostgreSQL DDL rolled back' "SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name='apps' AND column_name='client_type';" 0;fi
reset_database
if [[ "$driver" = postgres ]];then docker exec -i iam-dev-postgres-1 pg_restore -U iam -d "$database" --exit-on-error < "$evidence/$driver-fixture.dump"
else sql < "$evidence/$driver-fixture.sql";fi
apply all > "$evidence/$driver-upgrade.log" 2>&1
assert_value 'existing tenant preserved' "SELECT count(*) FROM tenants WHERE id='c1';" 1
assert_value 'public registration preserved' "SELECT client_type FROM apps WHERE id='c1-public';" public
assert_value 'secret requires confidential authentication' "SELECT token_endpoint_auth_method FROM apps WHERE id='c1-confidential';" client_secret_basic
assert_value 'known client types only' "SELECT count(*) FROM apps WHERE client_type NOT IN ('public','confidential');" 0
apply all > "$evidence/$driver-second-run.log" 2>&1
printf 'PASS repeat skips committed migrations\n'
# Re-execute SQL directly to exercise guarded DDL; approved narrowing survives.
query "UPDATE apps SET scopes='[\"openid\"]',resource_audiences='[\"custom-resource\"]' WHERE id='c1-public';"
sql < "$root/migrations/$driver/000019_oidc_client_policy.up.sql" > "$evidence/$driver-direct-repeat.log" 2>&1
if [[ "$driver" = postgres ]];then
 assert_value 'operator resource preserved' "SELECT resource_audiences->>0 FROM apps WHERE id='c1-public';" custom-resource
else
 assert_value 'operator resource preserved' "SELECT JSON_UNQUOTE(JSON_EXTRACT(resource_audiences,'\$[0]')) FROM apps WHERE id='c1-public';" custom-resource
fi
if sql < "$root/migrations/$driver/000019_oidc_client_policy.down.sql" > "$evidence/$driver-down-refused.log" 2>&1;then echo 'FAIL insecure downgrade accepted';exit 1;fi
baseline > "$evidence/$driver-clean-baseline.log" 2>&1
apply all > "$evidence/$driver-clean-init.log" 2>&1
printf 'PASS empty database initialization\n'
query 'SELECT version FROM schema_migrations ORDER BY version;'
