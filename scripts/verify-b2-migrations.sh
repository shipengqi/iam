#!/usr/bin/env bash
# Only disposable databases; real development volumes are never reset.
set -euo pipefail
umask 077
driver=${1:?postgres or mysql}
evidence=${2:?evidence directory}
[[ "$driver" = postgres || "$driver" = mysql ]] || exit 2
mkdir -p "$evidence"
database=iam_b2_migration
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
 else docker exec iam-dev-mysql-1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot -e "DROP DATABASE IF EXISTS iam_b2_migration; CREATE DATABASE iam_b2_migration CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"';fi
}
apply(){
 local mode=$1 max=0
 # Baseline stops before 000017; "all" has no upper bound.
 [[ "$mode" != baseline ]] || max=16
 "$migration_bin" run --root "$root/migrations" --dialect "$driver" --max "$max" --exec "$migration_exec"
}
baseline(){ reset_database;query 'CREATE TABLE schema_migrations(version VARCHAR(100) PRIMARY KEY);';apply baseline;}
assert_value(){ local actual;actual=$(query "$2");[[ "$actual" = "$3" ]] || { printf 'FAIL %s: %s expected %s\n' "$1" "$actual" "$3";exit 1; };printf 'PASS %s\n' "$1"; }
baseline > "$evidence/$driver-baseline.log" 2>&1
query "CREATE TABLE role_scope_migration_decisions(tenant_id VARCHAR(36) NOT NULL,role_id VARCHAR(36) NOT NULL,reason VARCHAR(512) NOT NULL,PRIMARY KEY(tenant_id,role_id));
INSERT INTO role_scope_migration_decisions(tenant_id,role_id,reason) VALUES ('b2','tenant','verified independent tenant grant');
INSERT INTO tenants(id,code,name,auth_policy,password_policy,login_policy) VALUES ('b2','b2','B2','{}','{}','{}');
INSERT INTO users(id,tenant_id,username,password_hash) VALUES ('u','b2','u','test-hash');
INSERT INTO orgs(id,tenant_id,code,name,path) VALUES ('A','b2','A','A','/A'),('B','b2','B','B','/B');
INSERT INTO user_orgs(id,tenant_id,user_id,org_id,status) VALUES ('mA','b2','u','A','active'),('mB','b2','u','B','active');
INSERT INTO roles(id,tenant_id,org_id,code,name,parent_id) VALUES ('org','b2',NULL,'org','org',NULL),('tenant','b2',NULL,'tenant','tenant','org'),('mixed','b2',NULL,'mixed','mixed',NULL),('unbound','b2',NULL,'unbound','unbound',NULL),('owned','b2','A','owned','owned',NULL),('super','b2',NULL,'superadmin','legacy','org');
INSERT INTO role_bindings(id,tenant_id,user_id,role_id,org_id,membership_id) VALUES ('org-grant','b2','u','org','A','mA'),('tenant-grant','b2','u','tenant',NULL,NULL),('mixed-org','b2','u','mixed','A','mA'),('mixed-empty','b2','u','mixed',NULL,NULL),('orphan','b2','u','unbound','B',NULL),('wrong-owned','b2','u','owned','B','mB'),('super-grant','b2','u','super',NULL,NULL);"
if [[ "$driver" = postgres ]];then docker exec iam-dev-postgres-1 pg_dump -U iam -Fc -d "$database" > "$evidence/$driver-fixture.dump"
else docker exec iam-dev-mysql-1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump -uroot --single-transaction --no-tablespaces iam_b2_migration' > "$evidence/$driver-fixture.sql";fi
# Force a late DDL failure to exercise PG rollback / MySQL restore recovery.
query 'CREATE TABLE platform_accounts(collision INTEGER);'
if apply all > "$evidence/$driver-expected-failure.log" 2>&1;then echo 'FAIL collision migration accepted';exit 1;fi
assert_value 'failed migration version not committed' "SELECT count(*) FROM schema_migrations WHERE version='000017_authorization_scopes';" 0
if [[ "$driver" = postgres ]];then assert_value 'PostgreSQL DDL rolled back' "SELECT count(*) FROM information_schema.columns WHERE table_name='tenants' AND column_name='kind';" 0;fi
reset_database
if [[ "$driver" = postgres ]];then docker exec -i iam-dev-postgres-1 pg_restore -U iam -d "$database" --exit-on-error < "$evidence/$driver-fixture.dump"
else sql < "$evidence/$driver-fixture.sql";fi
apply all > "$evidence/$driver-upgrade.log" 2>&1
assert_value 'organization and mixed roles stay organization scoped' "SELECT count(*) FROM roles WHERE id IN ('org','mixed','unbound','owned') AND scope_type='organization';" 4
assert_value 'explicit tenant sources survive' "SELECT count(*) FROM role_bindings WHERE id='tenant-grant' AND source_type='tenant' AND revoked_at IS NULL;" 1
assert_value 'ambiguous, orphan and mismatched sources revoked' "SELECT count(*) FROM role_bindings WHERE id IN ('mixed-empty','orphan','wrong-owned','super-grant') AND source_type='unverified' AND revoked_at IS NOT NULL;" 4
assert_value 'valid member sources preserved' "SELECT count(*) FROM role_bindings WHERE id IN ('org-grant','mixed-org') AND source_type='membership' AND membership_id='mA' AND revoked_at IS NULL;" 2
assert_value 'cross-scope inheritance removed' "SELECT count(*) FROM roles WHERE id='tenant' AND COALESCE(parent_id,'')='';" 1
assert_value 'legacy superadmin never bootstraps platform' 'SELECT count(*) FROM platform_accounts;' 0
assert_value 'no implicit delegation catalog' 'SELECT count(*) FROM role_delegations;' 0
apply all > "$evidence/$driver-second-run.log" 2>&1
printf 'PASS repeat skips committed migrations\n'
if sql < "$root/migrations/$driver/000017_authorization_scopes.down.sql" > "$evidence/$driver-down-refused.log" 2>&1;then echo 'FAIL insecure downgrade accepted';exit 1;fi
baseline > "$evidence/$driver-clean-baseline.log" 2>&1
apply all > "$evidence/$driver-clean-init.log" 2>&1
printf 'PASS empty database initialization\n'
query 'SELECT version FROM schema_migrations ORDER BY version;'
