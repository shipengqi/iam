#!/usr/bin/env bash
# Run only against disposable B1 databases on the isolated development host.
set -euo pipefail
umask 077
driver=${1:?postgres or mysql}
evidence=${2:?evidence directory}
mkdir -p "$evidence"
database=iam_b1_migration
root=$(cd "$(dirname "$0")/.." && pwd)
export database
# The shared platform/migrate module owns ordering, idempotency and recovery.
migration_bin="${MIGCONTRACT_BIN:-migcontract}"
command -v "$migration_bin" >/dev/null 2>&1 || { echo 'migcontract required (set MIGCONTRACT_BIN)' >&2; exit 2; }
migration_exec='docker exec -i iam-dev-postgres-1 psql -U iam -d "$database" -v ON_ERROR_STOP=1 -At'
if [ "$driver" = mysql ]; then
 migration_exec="docker exec -i iam-dev-mysql-1 sh -c 'MYSQL_PWD=\"\$MYSQL_ROOT_PASSWORD\" exec mysql -uroot --batch --raw --skip-column-names --unbuffered \"\$1\"' sh \"\$database\""
fi
sql() {
 if [ "$driver" = postgres ]; then
  docker exec -i iam-dev-postgres-1 psql -U iam -d "$database" -v ON_ERROR_STOP=1 -At
 else
  docker exec -i iam-dev-mysql-1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot --batch --raw --skip-column-names "$1"' sh "$database"
 fi
}
query() { printf '%s\n' "$1" | sql; }
reset_database() {
 if [ "$driver" = postgres ]; then
  docker exec iam-dev-postgres-1 dropdb -U iam --if-exists "$database"
  docker exec iam-dev-postgres-1 createdb -U iam "$database"
 else
  docker exec iam-dev-mysql-1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot -e "DROP DATABASE IF EXISTS iam_b1_migration; CREATE DATABASE iam_b1_migration CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"'
 fi
}
apply_migrations() {
 local mode=$1 max=16
 # Baseline stops before the invariant under test (000016); "all" includes it.
 [ "$mode" = baseline ] && max=15
 "$migration_bin" run --root "$root/migrations" --dialect "$driver" --max "$max" --exec "$migration_exec"
}
baseline() {
 reset_database
 query 'CREATE TABLE schema_migrations(version VARCHAR(100) PRIMARY KEY);'
 apply_migrations baseline
}
fixture() {
 query "INSERT INTO tenants(id,code,name,auth_policy,password_policy,login_policy) VALUES ('b1','b1','B1','{}','{}','{}');
 INSERT INTO users(id,tenant_id,username,password_hash,status,mfa_enabled) VALUES ('b1-u','b1','b1-u','test-hash','disabled',true),('b1-multi','b1','b1-multi','test-hash','active',false);
 INSERT INTO orgs(id,tenant_id,path,name,code) VALUES ('b1-A','b1','/b1-A','A','A'),('b1-B','b1','/b1-B','B','B');
 INSERT INTO user_orgs(tenant_id,user_id,org_id,is_primary) VALUES ('b1','b1-u','b1-A',true),('b1','b1-multi','b1-A',true),('b1','b1-multi','b1-B',true);
 INSERT INTO roles(id,tenant_id,code,name) VALUES ('b1-role','b1','viewer','viewer');
 INSERT INTO role_bindings(id,tenant_id,user_id,org_id,role_id) VALUES ('b1-good','b1','b1-u','b1-A','b1-role'),('b1-orphan','b1','b1-u','b1-B','b1-role'),('b1-tenant','b1','b1-u',NULL,'b1-role');
 INSERT INTO webauthn_credentials(id,tenant_id,user_id,credential_id,data) VALUES ('b1-key','b1','b1-u','legacy-key','{}');"
}
assert_zero() {
 local count
 count=$(query "$2")
 if [ "$count" != 0 ]; then printf 'FAIL %s: %s\n' "$1" "$count";exit 1;fi
 printf 'PASS %s\n' "$1"
}
baseline > "$evidence/$driver-baseline.log" 2>&1
fixture
if [ "$driver" = postgres ]; then
 docker exec iam-dev-postgres-1 pg_dump -U iam -Fc -d "$database" > "$evidence/$driver-fixture.dump"
else
 docker exec iam-dev-mysql-1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump -uroot --single-transaction --no-tablespaces iam_b1_migration' > "$evidence/$driver-fixture.sql"
fi
# This association passes the old schema but violates the new tenant-owner FK.
query "INSERT INTO user_orgs(tenant_id,user_id,org_id,is_primary) VALUES ('wrong-tenant','b1-u','b1-B',false);"
if apply_migrations all > "$evidence/$driver-expected-failure.log" 2>&1; then echo 'FAIL invalid tenant association was accepted';exit 1;fi
if [ "$driver" = postgres ]; then
 assert_zero 'PostgreSQL failed migration rolled back schema' "SELECT COUNT(*) FROM information_schema.columns WHERE table_name='users' AND column_name='credential_version';"
else
 assert_zero 'MySQL partial DDL has no committed migration version' "SELECT COUNT(*) FROM schema_migrations WHERE version='000016_identity_lifecycles';"
fi
reset_database
if [ "$driver" = postgres ]; then
 docker exec -i iam-dev-postgres-1 pg_restore -U iam -d "$database" --exit-on-error < "$evidence/$driver-fixture.dump"
else
 sql < "$evidence/$driver-fixture.sql"
fi
apply_migrations all > "$evidence/$driver-upgrade.log" 2>&1
assert_zero 'account state and independent versions' "SELECT COUNT(*) FROM users WHERE id='b1-u' AND (status <> 'suspended' OR credential_version <> 1 OR version <> 1 OR mfa_required <> true);"
assert_zero 'primary points to the exact member' "SELECT COUNT(*) FROM users u WHERE u.id='b1-u' AND NOT EXISTS (SELECT 1 FROM user_orgs m WHERE m.id=u.primary_membership_id AND m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.org_id='b1-A');"
assert_zero 'ambiguous primary is not invented' "SELECT COUNT(*) FROM users WHERE id='b1-multi' AND primary_membership_id IS NOT NULL;"
assert_zero 'member grant maps to original lifecycle' "SELECT COUNT(*) FROM role_bindings b WHERE b.id='b1-good' AND (b.revoked_at IS NOT NULL OR NOT EXISTS (SELECT 1 FROM user_orgs m WHERE m.id=b.membership_id AND m.org_id=b.org_id AND m.user_id=b.user_id AND m.tenant_id=b.tenant_id));"
assert_zero 'orphan grant is revoked' "SELECT COUNT(*) FROM role_bindings WHERE id='b1-orphan' AND revoked_at IS NULL;"
assert_zero 'independent tenant grant survives' "SELECT COUNT(*) FROM role_bindings WHERE id='b1-tenant' AND (revoked_at IS NOT NULL OR membership_id IS NOT NULL);"
assert_zero 'legacy authenticators require confirmation' "SELECT COUNT(*) FROM authenticators WHERE status <> 'pending' OR confirmed_at IS NOT NULL;"
apply_migrations all > "$evidence/$driver-second-run.log" 2>&1
printf 'PASS second migration run skips committed versions\n'
baseline > "$evidence/$driver-clean-baseline.log" 2>&1
apply_migrations all > "$evidence/$driver-clean-init.log" 2>&1
printf 'PASS clean initialization\n'
# The empty migrated database is retained for integration tests; no real data is dropped.
if [ "$driver" = mysql ];then query 'SELECT VERSION();';else query 'SELECT version();';fi
