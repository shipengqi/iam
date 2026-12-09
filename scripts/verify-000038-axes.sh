#!/usr/bin/env bash
# 000038 验证码配置双轴迁移的跨方言语义契约。
# 只操作一次性临时表，不触碰开发库中的任何业务数据。
# 用法: scripts/verify-000038-axes.sh <postgres-container> <mysql-container>
set -euo pipefail
pg_container=${1:?postgres container}
my_container=${2:?mysql container}

pg_sql() { docker exec -i "$pg_container" psql -U iam -d iam -v ON_ERROR_STOP=1 -At; }
my_sql() { docker exec -i "$my_container" sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot --batch --raw --skip-column-names "$1"' sh iam; }

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# 两侧相同 fixture：合法值、null、缺失、脏值。
cat > "$tmp/fixture.pg.sql" <<'EOF'
DROP TABLE IF EXISTS t038;
CREATE TABLE t038 (id text, auth_policy jsonb, login_policy jsonb, policy_version int);
INSERT INTO t038 VALUES
 ('image','{"captcha_mode":"image"}','{"captcha_after":3}',1),
 ('behavior','{"captcha_mode":"behavior"}','{"captcha_after":7}',1),
 ('null','{"captcha_mode":null}','{"captcha_after":null}',1),
 ('missing','{}','{}',1),
 ('dirty','{"captcha_mode":"weird"}','{"captcha_after":"abc"}',1);
EOF
cat > "$tmp/fixture.my.sql" <<'EOF'
DROP TABLE IF EXISTS t038;
CREATE TABLE t038 (id varchar(32), auth_policy json, login_policy json, policy_version int);
INSERT INTO t038 VALUES
 ('image',JSON_OBJECT('captcha_mode','image'),JSON_OBJECT('captcha_after',3),1),
 ('behavior',JSON_OBJECT('captcha_mode','behavior'),JSON_OBJECT('captcha_after',7),1),
 ('null',JSON_OBJECT('captcha_mode',NULL),JSON_OBJECT('captcha_after',NULL),1),
 ('missing',JSON_OBJECT(),JSON_OBJECT(),1),
 ('dirty',JSON_OBJECT('captcha_mode','weird'),JSON_OBJECT('captcha_after','abc'),1);
EOF

sed 's/tenants/t038/g' "$root/migrations/postgres/000038_captcha_axes.up.sql" >> "$tmp/fixture.pg.sql"
sed 's/tenants/t038/g' "$root/migrations/mysql/000038_captcha_axes.up.sql" >> "$tmp/fixture.my.sql"

cat > "$tmp/result.pg.sql" <<'EOF'
SELECT id||'|'||(auth_policy->>'captcha_image_enabled')||'|'||(auth_policy->>'captcha_behavior_enabled')||'|'||(login_policy->>'behavior_captcha_after')||'|'||policy_version FROM t038 ORDER BY id;
EOF
cat > "$tmp/result.my.sql" <<'EOF'
SELECT CONCAT(id,'|',JSON_UNQUOTE(JSON_EXTRACT(auth_policy,'$.captcha_image_enabled')),'|',JSON_UNQUOTE(JSON_EXTRACT(auth_policy,'$.captcha_behavior_enabled')),'|',JSON_UNQUOTE(JSON_EXTRACT(login_policy,'$.behavior_captcha_after')),'|',policy_version) FROM t038 ORDER BY id;
EOF

pg_sql < "$tmp/fixture.pg.sql" > /dev/null
my_sql < "$tmp/fixture.my.sql" > /dev/null
pg_sql < "$tmp/result.pg.sql" | sort > "$tmp/pg.out"
my_sql < "$tmp/result.my.sql" | sort > "$tmp/my.out"

if ! diff -u "$tmp/pg.out" "$tmp/my.out"; then
  echo 'FAIL: postgres/mysql 000038 up 语义不一致' >&2
  exit 1
fi
echo "PASS 000038 up: 两侧 $(wc -l < "$tmp/pg.out" | tr -d ' ') 组输入语义一致"

# down 同样对账：both=true 的有损回滚语义也必须两侧一致。
cat > "$tmp/dfixture.pg.sql" <<'EOF'
DROP TABLE IF EXISTS t038d;
CREATE TABLE t038d (id text, auth_policy jsonb, login_policy jsonb, policy_version int);
INSERT INTO t038d VALUES
 ('both','{"captcha_image_enabled":true,"captcha_behavior_enabled":true}','{"behavior_captcha_after":5}',1),
 ('image','{"captcha_image_enabled":true,"captcha_behavior_enabled":false}','{"behavior_captcha_after":3}',1),
 ('none','{"captcha_image_enabled":false,"captcha_behavior_enabled":false}','{"behavior_captcha_after":null}',1),
 ('dirty','{"captcha_behavior_enabled":"x"}','{"behavior_captcha_after":"abc"}',1);
EOF
cat > "$tmp/dfixture.my.sql" <<'EOF'
DROP TABLE IF EXISTS t038d;
CREATE TABLE t038d (id varchar(32), auth_policy json, login_policy json, policy_version int);
INSERT INTO t038d VALUES
 ('both',JSON_OBJECT('captcha_image_enabled',true,'captcha_behavior_enabled',true),JSON_OBJECT('behavior_captcha_after',5),1),
 ('image',JSON_OBJECT('captcha_image_enabled',true,'captcha_behavior_enabled',false),JSON_OBJECT('behavior_captcha_after',3),1),
 ('none',JSON_OBJECT('captcha_image_enabled',false,'captcha_behavior_enabled',false),JSON_OBJECT('behavior_captcha_after',NULL),1),
 ('dirty',JSON_OBJECT('captcha_behavior_enabled','x'),JSON_OBJECT('behavior_captcha_after','abc'),1);
EOF
sed 's/tenants/t038d/g' "$root/migrations/postgres/000038_captcha_axes.down.sql" >> "$tmp/dfixture.pg.sql"
sed 's/tenants/t038d/g' "$root/migrations/mysql/000038_captcha_axes.down.sql" >> "$tmp/dfixture.my.sql"

cat > "$tmp/dresult.pg.sql" <<'EOF'
SELECT id||'|'||(auth_policy->>'captcha_mode')||'|'||(login_policy->>'captcha_after')||'|'||policy_version FROM t038d ORDER BY id;
EOF
cat > "$tmp/dresult.my.sql" <<'EOF'
SELECT CONCAT(id,'|',JSON_UNQUOTE(JSON_EXTRACT(auth_policy,'$.captcha_mode')),'|',JSON_UNQUOTE(JSON_EXTRACT(login_policy,'$.captcha_after')),'|',policy_version) FROM t038d ORDER BY id;
EOF

pg_sql < "$tmp/dfixture.pg.sql" > /dev/null
my_sql < "$tmp/dfixture.my.sql" > /dev/null
pg_sql < "$tmp/dresult.pg.sql" | sort > "$tmp/pgd.out"
my_sql < "$tmp/dresult.my.sql" | sort > "$tmp/myd.out"

if ! diff -u "$tmp/pgd.out" "$tmp/myd.out"; then
  echo 'FAIL: postgres/mysql 000038 down 语义不一致' >&2
  exit 1
fi
echo "PASS 000038 down: 两侧 $(wc -l < "$tmp/pgd.out") 组输入语义一致"

pg_sql <<'EOF' > /dev/null
DROP TABLE IF EXISTS t038, t038d;
EOF
my_sql <<'EOF' > /dev/null
DROP TABLE IF EXISTS t038, t038d;
EOF
