#!/usr/bin/env python3
"""Run B3 and affected B1/B2 tests sequentially against migrated real databases."""
import os
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit

driver, evidence, run = sys.argv[1:]
env = dict(os.environ)
if driver == "postgres":
    parsed = urlsplit(env["DB_DSN"])
    env["B1_DB_DSN"] = urlunsplit((parsed.scheme, parsed.netloc, "/iam_b3_migration", parsed.query, ""))
elif driver == "mysql":
    password = subprocess.check_output(["docker", "exec", "iam-dev-mysql-1", "printenv", "MYSQL_ROOT_PASSWORD"]).decode().strip()
    env["B1_DB_DSN"] = "root:" + password + "@tcp(127.0.0.1:3306)/iam_b3_migration?parseTime=true&charset=utf8mb4"
else:
    raise SystemExit("unsupported driver")
env["B1_DB_DRIVER"] = driver
env["B1_REDIS_ADDR"] = env["REDIS_ADDR"]
packages = ["packages/go/platform/uow", "apps/admin-apiserver/internal/repository", "apps/auth-service/internal/policysnapshot", "packages/go/platform/membership", "packages/go/platform/platformauth"]
failed = False
for package in packages:
    path = os.path.join(evidence, driver + "-" + package.split("/")[-1] + "-" + run + ".log")
    cmd = ["go", "test", "github.com/iam-platform/iam/" + package, "-run", "TestB[123]", "-v", "-count=1"]
    with open(path, "w") as log:
        result = subprocess.run(cmd, cwd="/opt/iam-dev/repo", env=env, stdout=log, stderr=subprocess.STDOUT)
    with open(path) as log:
        output = log.read()
    passed = result.returncode == 0 and "--- SKIP:" not in output and "--- PASS:" in output
    print(driver, package, "PASS" if passed else "FAIL", "exit=" + str(result.returncode))
    for line in output.splitlines():
        if line.startswith(("--- PASS:", "--- FAIL:", "--- SKIP:", "ok\t", "FAIL\t")):
            print(line)
    failed = failed or not passed
raise SystemExit(1 if failed else 0)
