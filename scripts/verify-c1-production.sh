#!/usr/bin/env bash
set -euo pipefail
umask 077
root=/opt/iam-dev/repo
evidence=$1
mkdir -p "$evidence"
. /opt/iam-dev/config/toolchain.sh
set -a
. /opt/iam-dev/config/runtime.env
set +a
cd "$root"
python3 - <<'PY'
import socket
for port in (8080,8081,8082,18090,18091):
 s=socket.socket()
 try:s.bind(('127.0.0.1',port))
 except OSError:raise SystemExit('existing listener on '+str(port))
 finally:s.close()
PY
pids=""
cleanup(){
 local result=$? pid status
 trap - EXIT
 set +e
 for pid in $pids;do kill -TERM "$pid" 2>/dev/null;done
 for pid in $pids;do wait "$pid";status=$?;printf 'process %s exit=%s\n' "$pid" "$status" >> "$evidence/process-exits.log";[[ "$status" = 0 ]] || result=1;done
 exit "$result"
}
trap cleanup EXIT
# C1 exercises many authorize requests in one window; A2's small-limit matrix
# verifies limiting separately. These are process overrides, never runtime.env edits.
AUTH_ADDR=127.0.0.1:8080 AUTH_GRPC_LISTEN_ADDR=127.0.0.1:18090 POLICY_CACHE_TTL_SECONDS=3600 POLICY_RECONCILE_SECONDS=3600 RATE_LIMIT_LOGIN=1000 RATE_LIMIT_TOKEN=1000 /opt/iam-dev/bin/auth-service > "$evidence/auth-1.log" 2>&1 &
pids="$pids $!"
AUTH_ADDR=127.0.0.1:8082 AUTH_GRPC_LISTEN_ADDR=127.0.0.1:18091 POLICY_CACHE_TTL_SECONDS=3600 POLICY_RECONCILE_SECONDS=3600 RATE_LIMIT_LOGIN=1000 RATE_LIMIT_TOKEN=1000 /opt/iam-dev/bin/auth-service > "$evidence/auth-2.log" 2>&1 &
pids="$pids $!"
IAM_SEED_FILE= /opt/iam-dev/bin/admin-apiserver > "$evidence/admin.log" 2>&1 &
pids="$pids $!"
python3 - <<'PY'
import socket,time
for i in range(60):
 try:
  for port in (8080,8081,8082,18090,18091):
   s=socket.create_connection(('127.0.0.1',port),timeout=.2);s.close()
  print('two formal auth processes and admin ready');break
 except OSError:time.sleep(.5)
else:raise SystemExit('formal listeners not ready')
PY
export C1_AUTH_URL=http://127.0.0.1:8080 C1_ADMIN_URL=http://127.0.0.1:8081
export B1_DB_DRIVER=postgres B1_DB_DSN="$DB_DSN" B1_REDIS_ADDR="$REDIS_ADDR"
export B3_AUTH_GRPC_TARGETS=127.0.0.1:18090,127.0.0.1:18091 B3_ADMIN_URL="$C1_ADMIN_URL"
for run in first second;do
 go test github.com/iam-platform/iam/apps/auth-service/internal/handler -run '^TestC1ProductionIndependentRP$' -v -count=1 > "$evidence/c1-$run.log" 2>&1
 go test github.com/iam-platform/iam/apps/auth-service/internal/grpcserver -run '^TestB3ProductionTwoReplicasAndDurableWrites$' -v -count=1 > "$evidence/b3-$run.log" 2>&1
 python3 - "$evidence/c1-$run.log" "$evidence/b3-$run.log" <<'PY'
import sys
for path in sys.argv[1:]:
 text=open(path).read()
 if '--- SKIP:' in text or '--- PASS:' not in text or 'FAIL' in text:raise SystemExit('formal matrix did not pass: '+path)
print('C1 independent public/confidential RP and B3 two-replica regression passed')
PY
done
