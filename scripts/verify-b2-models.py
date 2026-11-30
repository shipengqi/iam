#!/usr/bin/env python3
"""Run real model tests using private runtime configuration, without printing DSNs."""
import os
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit

driver, evidence, run = sys.argv[1:]
env = dict(os.environ)
if driver == "postgres":
    parsed = urlsplit(env["DB_DSN"])
    env["B1_DB_DSN"] = urlunsplit((parsed.scheme, parsed.netloc, "/iam_b2_migration", parsed.query, ""))
elif driver == "mysql":
    password = subprocess.check_output(["docker", "exec", "iam-dev-mysql-1", "printenv", "MYSQL_ROOT_PASSWORD"]).decode().strip()
    env["B1_DB_DSN"] = "root:" + password + "@tcp(127.0.0.1:3306)/iam_b2_migration?parseTime=true&charset=utf8mb4"
else:
    raise SystemExit("unsupported driver")
env["B1_DB_DRIVER"] = driver
env["B1_REDIS_ADDR"] = env["REDIS_ADDR"]
packages = [
    "packages/go/platform/platformauth",
    "packages/go/platform/membership",
    "apps/admin-apiserver/internal/repository",
    "apps/auth-service/internal/mfa",
    "apps/auth-service/internal/oidc",
    "apps/auth-service/internal/webauthn",
    "apps/auth-service/internal/handler",
]
cmd = ["go", "test"] + ["github.com/iam-platform/iam/" + p for p in packages] + ["-run", "TestB[12]", "-v", "-count=1"]
path = os.path.join(evidence, driver + "-models-" + run + ".log")
with open(path, "w") as log:
    result = subprocess.run(cmd, cwd="/opt/iam-dev/repo", env=env, stdout=log, stderr=subprocess.STDOUT)
    if result.returncode == 0:
        # Singleton platform fixtures must run after the other package cleans up.
        result = subprocess.run(["go", "test", "github.com/iam-platform/iam/apps/auth-service/internal/grpcserver", "-run", "TestB2(AuthorizeBusinessSuperadminHasNoBypass|AuthoritativePlatformTarget)$", "-v", "-count=1"], cwd="/opt/iam-dev/repo", env=env, stdout=log, stderr=subprocess.STDOUT)
with open(path) as log:
    output = log.read()
print(driver, "model tests:", "PASS" if result.returncode == 0 and "--- SKIP:" not in output else "FAIL", "exit=" + str(result.returncode))
for line in output.splitlines():
    if line.startswith(("--- PASS:", "--- FAIL:", "--- SKIP:", "ok\t", "FAIL\t")):
        print(line)
raise SystemExit(result.returncode if result.returncode else (1 if "--- SKIP:" in output else 0))
