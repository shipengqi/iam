#!/usr/bin/env bash
set -euo pipefail
umask 077
root=/opt/iam-dev/repo
evidence=/opt/iam-dev/logs/implementation/B3-20261130
. /opt/iam-dev/config/toolchain.sh
set -a
. /opt/iam-dev/config/runtime.env
set +a
cd "$root"
python3 - <<'PY'
import socket
for port in (8080,8081,8082,18090,18091):
    s=socket.socket()
    try:
        s.bind(('127.0.0.1',port))
    except OSError:
        raise SystemExit('existing listener on port '+str(port)+'; refusing to replace it')
    finally:
        s.close()
PY
pids=()
cleanup(){
 local status=$? pid result
 trap - EXIT
 set +e
 for pid in "${pids[@]}";do kill -TERM "$pid" 2>/dev/null;done
 for pid in "${pids[@]}";do wait "$pid";result=$?;printf 'process %s exit=%s\n' "$pid" "$result" >> "$evidence/process-exits.log";if [[ "$result" != 0 ]];then status=1;fi;done
 exit "$status"
}
trap cleanup EXIT
POLICY_CACHE_TTL_SECONDS=3600 POLICY_RECONCILE_SECONDS=3600 AUTH_ADDR=127.0.0.1:8080 AUTH_GRPC_LISTEN_ADDR=127.0.0.1:18090 /opt/iam-dev/bin/auth-service > "$evidence/auth-1.log" 2>&1 &
pids+=("$!")
POLICY_CACHE_TTL_SECONDS=3600 POLICY_RECONCILE_SECONDS=3600 AUTH_ADDR=127.0.0.1:8082 AUTH_GRPC_LISTEN_ADDR=127.0.0.1:18091 /opt/iam-dev/bin/auth-service > "$evidence/auth-2.log" 2>&1 &
pids+=("$!")
/opt/iam-dev/bin/admin-apiserver > "$evidence/admin.log" 2>&1 &
pids+=("$!")
python3 - <<'PY'
import socket,time
for i in range(60):
    try:
        for port in (8080,8081,8082,18090,18091):
            s=socket.create_connection(('127.0.0.1',port),timeout=.2)
            s.close()
        print('formal auth replicas and admin listeners ready')
        break
    except OSError:
        time.sleep(.5)
else:
    raise SystemExit('formal listeners not ready')
PY
export B3_AUTH_GRPC_TARGETS=127.0.0.1:18090,127.0.0.1:18091
export B3_ADMIN_URL=http://127.0.0.1:8081
for run in verified-first verified-second;do
 go test github.com/iam-platform/iam/apps/auth-service/internal/grpcserver -run TestB3ProductionTwoReplicasAndDurableWrites -v -count=1 > "$evidence/production-$run.log" 2>&1
 python3 - "$evidence/production-$run.log" <<'PY_CHECK'
import sys
output=open(sys.argv[1]).read()
if "--- SKIP:" in output or "--- PASS: TestB3Production" not in output:
    raise SystemExit("formal test skipped or did not execute")
PY_CHECK
 tail -5 "$evidence/production-$run.log"
done
