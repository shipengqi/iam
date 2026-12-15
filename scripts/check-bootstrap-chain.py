#!/usr/bin/env python3
"""Run shipped seed against ECS images in an isolated database and Redis.

Run on ECS: python3 scripts/check-bootstrap-chain.py --repo /opt/iam-dev/repo
All test resources are removed, including after failure. Never prints tokens.
"""
import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import subprocess
import struct
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run(args, data=None):
    stdin = {"stdin": subprocess.DEVNULL} if data is None else {"input": data}
    result = subprocess.run(args, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True, timeout=120, **stdin)
    if result.returncode:
        raise RuntimeError("command failed: " + args[0] + " (output withheld)")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default="/opt/iam-dev/repo")
    parser.add_argument("--postgres", default="iam-dev-postgres-1")
    parser.add_argument("--network", default="iam-dev_default")
    parser.add_argument("--go-tests", action="store_true", help="Run platform bootstrap SQL regression in the isolated database")
    args = parser.parse_args()
    repo = Path(args.repo)
    tag = "iam_chain_" + secrets.token_hex(5)
    database = tag
    containers, failed = [], []
    pg = ["docker", "exec", "-i", args.postgres, "psql", "-X", "-v",
          "ON_ERROR_STOP=1", "-U", "iam", "-d"]
    scratch = tempfile.TemporaryDirectory(prefix=tag)
    directory = Path(scratch.name)

    def check(name, action):
        try:
            action()
            print("PASS " + name, flush=True)
            return True
        except Exception as error:
            detail = str(error) if isinstance(error, AssertionError) else type(error).__name__
            print("FAIL " + name + ": " + detail, flush=True)
            failed.append(name)
            return False

    def env_file(name, values):
        path = directory / name
        path.write_text("".join(key + "=" + value + "\n" for key, value in values.items()))
        os.chmod(str(path), 0o600)
        return path

    def inspect(name):
        return json.loads(run(["docker", "inspect", name]))[0]

    def endpoint(name, port):
        binding = inspect(name)["NetworkSettings"]["Ports"]
        return "http://127.0.0.1:" + binding[str(port) + "/tcp"][0]["HostPort"]

    def start(name, image, environment, ports=(), mounts=()):
        command = ["docker", "run", "-d", "--name", name, "--network", args.network]
        for port in ports:
            command += ["-p", "127.0.0.1::" + str(port)]
        for mount in mounts:
            command += ["-v", mount]
        command += ["--env-file", str(environment), image]
        containers.append(name)
        run(command)
        if ports:
            return endpoint(name, ports[0])

    def wait(url):
        for _ in range(100):
            try:
                with urllib.request.urlopen(url, timeout=1) as response:
                    if response.status == 200:
                        return
            except urllib.error.HTTPError as error:
                if error.code < 500:
                    return  # Listener is up; actual chain assertions follow.
            except (urllib.error.URLError, OSError):
                time.sleep(0.1)
        raise AssertionError("service did not become ready")

    cookies = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies), NoRedirect())

    def request(url, body=None, headers=None, form=False):
        headers = dict(headers or {})
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
            body = (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
        try:
            response = opener.open(urllib.request.Request(url, data=body, headers=headers), timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        raw = response.read()
        try:
            result = json.loads(raw)
        except ValueError:
            result = None
        return response.code, response.headers, result

    try:
        run(pg + ["postgres", "-c", "CREATE DATABASE " + database])
        for migration in sorted((repo / "migrations/postgres").glob("*.up.sql")):
            run(pg + [database, "--single-transaction"], migration.read_text())
        print("PASS clean database migrations", flush=True)
        source = inspect("iam-test-auth")
        values = dict(item.split("=", 1) for item in source["Config"]["Env"] if "=" in item)
        parsed = urllib.parse.urlsplit(values["DB_DSN"])
        values["DB_DSN"] = urllib.parse.urlunsplit(parsed._replace(path="/" + database))
        if args.go_tests:
            test_env = dict(os.environ)
            credentials = parsed.netloc.rsplit("@", 1)[0]
            test_env.update(B1_DB_DSN=urllib.parse.urlunsplit(parsed._replace(
                netloc=credentials + "@127.0.0.1:5432", path="/" + database)), B1_DB_DRIVER="postgres")
            test_env.update(TEST_PG_DSN=test_env["B1_DB_DSN"], TEST_DB_DRIVER="postgres")

            def platform_test():
                result = subprocess.run(["bash", "-c",
                    '. "$1"; cd "$2"; go test ./packages/go/platform/platformauth -run TestB2IndependentPlatformLifecycle -count=1',
                    "audit", "/opt/iam-dev/config/toolchain.sh", str(repo)],
                    env=test_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
                assert result.returncode == 0, "platform initialization with the current password hash failed"
            check("platform initialization with current password hashing", platform_test)

            def seed_test():
                result = subprocess.run(["bash", "-c",
                    '. "$1"; cd "$2"; go test ./apps/admin-apiserver/internal/seed -count=1',
                    "audit", "/opt/iam-dev/config/toolchain.sh", str(repo)],
                    env=test_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
                if result.returncode:
                    for line in result.stdout.splitlines():
                        if line.startswith("--- FAIL:") or ("seed_test.go:" in line and "hash" not in line.lower()):
                            print(line, flush=True)
                assert result.returncode == 0, "real SQL seed regression failed"
            check("seed SQL rollback, idempotency and client registration", seed_test)
        redis = tag + "_redis"
        start(redis, inspect("iam-dev-redis-1")["Config"]["Image"], env_file("redis.env", {}))
        values.update(REDIS_ADDR=redis + ":6379", REDIS_URL="", MQ_DRIVER="memory",
                      AUTH_ADDR=":8080", AUTH_GRPC_LISTEN_ADDR=":18090", COOKIE_SECURE="false",
                      AUTH_ISSUER="http://localhost:8080", PAGES_BASE_URL="http://localhost:5173",
                      SMTP_HOST="", MAIL_REQUIRED="false")
        values.update(RATE_LIMIT_LOGIN="100", RATE_LIMIT_TOKEN="100")
        seed = json.loads((repo / "configs/seed.example.json").read_text())
        user = next(user for user in seed["users"] if user["id"] == "u-bootstrap-admin")
        password = secrets.token_urlsafe(32)
        user.pop("password_bcrypt", None)
        user["password"] = password
        seed["users"].append(dict(tenant="bootstrap", id="u-bootstrap-ordinary",
                                  username="ordinary", password=password, email="unverified@example.test"))
        seed_path = directory / "seed.json"
        seed_path.write_text(json.dumps(seed))
        os.chmod(str(seed_path), 0o600)
        mounts = [str(seed_path) + ":/etc/iam/seed.json:ro"]
        auth_name = tag + "_auth"
        auth = start(auth_name, source["Config"]["Image"], env_file("auth.env", values), [8080])
        check("auth starts before tenant initialization", lambda: wait(auth + "/healthz"))
        values.update(ADMIN_ADDR=":8081", AUTH_GRPC_TARGET=auth_name + ":18090")
        admin_name = tag + "_admin"
        admin_image = inspect("iam-test-admin")["Config"]["Image"]
        admin_env = env_file("admin.env", values)

        def initialize():
            initializer = tag + "_initialize"
            containers.append(initializer)
            command = ["docker", "run", "--rm", "--name", initializer, "--user", "0:0", "--network", args.network,
                       "--env-file", str(admin_env), "-v", mounts[0],
                       "-e", "IAM_SEED_FILE=/etc/iam/seed.json", admin_image, "--initialize-only"]
            run(command)
            # Reapplying a seed must not rotate the password or recreate grants.
            before = run(pg + [database, "-At"], "SELECT password_hash FROM users WHERE id='u-bootstrap-admin';")
            user["password"] = secrets.token_urlsafe(32)
            seed_path.write_text(json.dumps(seed))
            run(command)
            after = run(pg + [database, "-At"], "SELECT password_hash FROM users WHERE id='u-bootstrap-admin';")
            assert before and before == after, "repeated initialization reset the password"
        check("standalone initialization and repeat preserve admin credentials", initialize)
        admin = start(admin_name, admin_image, admin_env, [8081])
        if not check("admin starts after standalone initialization", lambda: wait(admin + "/healthz")):
            return 1
        tenant_headers, state = {"X-Tenant-ID": "t-bootstrap"}, {}

        def discovery_routes():
            status, _, document = request(auth + "/t/t-bootstrap/.well-known/openid-configuration")
            assert status == 200, "tenant discovery unavailable"
            path = urllib.parse.urlsplit(document["introspection_endpoint"]).path
            status, _, _ = request(auth + path, {"token": "invalid", "resource": "/api/v1/users", "action": "GET"})
            assert status == 401, "advertised introspection endpoint HTTP " + str(status)
        check("discovery introspection endpoint is mounted and protected", discovery_routes)

        def login():
            status, _, body = request(auth + "/api/v1/auth/login",
                                      {"identifier": "admin", "password": password}, tenant_headers)
            assert status == 200, "login HTTP " + str(status) + " " + str((body or {}).get("error", {}).get("code", ""))
            assert list(cookies), "missing SSO cookie"
        if not check("bootstrap password login without SMTP", login):
            return 1
        app = next(app for app in seed["apps"] if app["client_id"] == "console")
        callback = app["redirect_uris"][0]

        def authorize():
            verifier = secrets.token_urlsafe(48)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            request_state = secrets.token_urlsafe(24)
            params = dict(client_id="console", redirect_uri=callback, response_type="code",
                          scope="openid profile", resource="iam-admin", state=request_state,
                          nonce=secrets.token_urlsafe(24), code_challenge=challenge, code_challenge_method="S256")
            # PAR is mandatory by default: push the authorization request first,
            # then authorize with only client_id + request_uri.
            par_status, _, par_body = request(auth + "/t/t-bootstrap/oauth2/par", params, form=True)
            assert par_status == 201 and par_body and par_body.get("request_uri"), \
                "PAR HTTP " + str(par_status)
            authorize_params = dict(client_id="console", request_uri=par_body["request_uri"])
            status, headers, _ = request(auth + "/t/t-bootstrap/oauth2/authorize?" + urllib.parse.urlencode(authorize_params))
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(headers.get("Location", "")).query)
            assert status == 302 and query.get("code"), "authorization " + str(query.get("error", [status]))
            assert query.get("state") == [request_state], "state mismatch"
            state.update(code=query["code"][0], verifier=verifier)
        if not check("console authorization with registered resource", authorize):
            return 1

        def exchange():
            status, _, body = request(auth + "/t/t-bootstrap/oauth2/token", dict(
                grant_type="authorization_code", client_id="console", redirect_uri=callback,
                code=state["code"], code_verifier=state["verifier"]), form=True)
            assert status == 200 and body.get("access_token") and body.get("refresh_token"), "token exchange HTTP " + str(status)
            state.update(tokens=body)
        if not check("authorization code exchange", exchange):
            return 1

        def users(expected=200, target="t-bootstrap"):
            status, _, _ = request(admin + "/api/v1/users", headers={
                "X-Tenant-ID": target, "Authorization": "Bearer " + state["tokens"]["access_token"]})
            assert status == expected, "users HTTP " + str(status) + ", expected " + str(expected)
        check("bootstrap admin authorization", users)

        def rejected_password():
            status, headers, _ = request(auth + "/api/v1/auth/login",
                                         {"identifier": "admin", "password": "incorrect-password"}, tenant_headers)
            assert status in (400, 401) and not headers.get("Set-Cookie"), "bad password HTTP " + str(status) + " or unexpected credential delivery"
        check("incorrect password cannot create a session", rejected_password)

        def unverified_email():
            status, headers, body = request(auth + "/api/v1/auth/login",
                                           {"identifier": "ordinary", "password": password}, tenant_headers)
            assert status == 401 and body["error"]["code"] == "EMAIL_VERIFICATION_REQUIRED", "email policy not enforced"
            assert not headers.get("Set-Cookie"), "unverified email delivered credentials"
        check("ordinary unverified email remains restricted", unverified_email)

        def ordinary_authorization():
            saved_state, saved_cookies = dict(state), list(cookies)
            run(pg + [database, "-At"], "UPDATE users SET email='' WHERE id='u-bootstrap-ordinary';")
            try:
                cookies.clear()
                status, _, _ = request(auth + "/api/v1/auth/login",
                    dict(identifier="ordinary", password=password), tenant_headers)
                assert status == 200, "ordinary password login failed"
                authorize()
                exchange()
                users(403)
            finally:
                state.clear()
                state.update(saved_state)
                cookies.clear()
                for cookie in saved_cookies:
                    cookies.set_cookie(cookie)
                run(pg + [database, "-At"], "UPDATE users SET email='unverified@example.test' WHERE id='u-bootstrap-ordinary';")
        check("ordinary authenticated user has no admin privileges", ordinary_authorization)

        def code_replay():
            status, _, _ = request(auth + "/t/t-bootstrap/oauth2/token", dict(
                grant_type="authorization_code", client_id="console", redirect_uri=callback,
                code=state["code"], code_verifier=state["verifier"]), form=True)
            assert status == 400, "authorization code was reusable"
        check("authorization code replay rejected", code_replay)

        def anonymous():
            status, _, _ = request(admin + "/api/v1/users", headers=tenant_headers)
            assert status == 401, "anonymous access HTTP " + str(status)
        check("anonymous admin access rejected", anonymous)
        check("cross-tenant admin access rejected", lambda: users(403, "other-tenant"))

        def refresh():
            status, _, body = request(auth + "/t/t-bootstrap/oauth2/token", dict(
                grant_type="refresh_token", client_id="console", refresh_token=state["tokens"]["refresh_token"]), form=True)
            assert status == 200 and body.get("access_token"), "refresh HTTP " + str(status)
            state["tokens"].update(body)
            users()
        check("refresh and subsequent admin access", refresh)

        def permission_change():
            # Fixture changes use the same authoritative policy version as UoW.
            role = run(pg + [database, "-At"], "SELECT id FROM roles WHERE tenant_id='t-bootstrap' AND code='admin';").strip()
            run(pg + [database, "-At"], "BEGIN; UPDATE role_bindings SET revoked_at=now() WHERE tenant_id='t-bootstrap' AND user_id='u-bootstrap-admin' AND role_id='" + role + "'; UPDATE tenants SET policy_version=policy_version+1 WHERE id='t-bootstrap'; COMMIT;")
            try:
                users(403)
            finally:
                run(pg + [database, "-At"], "BEGIN; UPDATE role_bindings SET revoked_at=NULL WHERE tenant_id='t-bootstrap' AND user_id='u-bootstrap-admin' AND role_id='" + role + "'; UPDATE tenants SET policy_version=policy_version+1 WHERE id='t-bootstrap'; COMMIT;")
            users()
        check("permission revocation and restoration apply immediately", permission_change)

        def account_change():
            run(pg + [database, "-At"], "UPDATE users SET status='suspended' WHERE id='u-bootstrap-admin';")
            try:
                users(401)
            finally:
                run(pg + [database, "-At"], "UPDATE users SET status='active' WHERE id='u-bootstrap-admin';")
            users()
        check("suspended account cannot use an existing access token", account_change)

        def restart():
            nonlocal auth, admin
            run(["docker", "restart", auth_name, admin_name])
            # Docker can allocate new ephemeral host ports on a container restart.
            auth, admin = endpoint(auth_name, 8080), endpoint(admin_name, 8081)
            wait(auth + "/healthz")
            wait(admin + "/healthz")
            users()
        check("restart preserves credentials and seed is idempotent", restart)

        def without_sso():
            run(pg + [database, "-At"], "UPDATE tenants SET auth_policy=jsonb_set(auth_policy,'{sso_enabled}','false'), policy_version=policy_version+1 WHERE id='t-bootstrap';")
            try:
                cookies.clear()
                verifier = secrets.token_urlsafe(48)
                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                binding = dict(client_id="console", redirect_uri=callback, response_type="code",
                               scope="openid profile", resource="iam-admin", state=secrets.token_urlsafe(24),
                               nonce=secrets.token_urlsafe(24), code_challenge=challenge, code_challenge_method="S256")
                status, headers, body = request(auth + "/api/v1/auth/login",
                    dict(identifier="admin", password=password, authorization=binding), tenant_headers)
                assert status == 200 and not headers.get("Set-Cookie"), "SSO-off login did not complete without a cookie"
                delivery = body["data"]["authorization_url"]
                parsed = urllib.parse.urlsplit(delivery)
                status, headers, _ = request(auth + parsed.path + "?" + parsed.query)
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(headers.get("Location", "")).query)
                assert status == 302 and query.get("code"), "SSO-off transaction did not return an authorization code"
                status, _, body = request(auth + "/t/t-bootstrap/oauth2/token", dict(
                    grant_type="authorization_code", client_id="console", redirect_uri=callback,
                    code=query["code"][0], code_verifier=verifier), form=True)
                assert status == 200 and body.get("access_token"), "SSO-off code exchange failed"
                status, _, _ = request(admin + "/api/v1/users", headers={
                    "X-Tenant-ID": "t-bootstrap", "Authorization": "Bearer " + body["access_token"]})
                assert status == 200, "SSO-off credentials cannot access admin API"
            finally:
                run(pg + [database, "-At"], "UPDATE tenants SET auth_policy=jsonb_set(auth_policy,'{sso_enabled}','true'), policy_version=policy_version+1 WHERE id='t-bootstrap';")
        check("SSO disabled still completes login and admin authorization", without_sso)

        def logout():
            _, _, discovery = request(auth + "/t/t-bootstrap/.well-known/openid-configuration")
            path = urllib.parse.urlsplit(discovery["end_session_endpoint"]).path
            status, headers, _ = request(auth + path + "?" + urllib.parse.urlencode(dict(
                id_token_hint=state["tokens"].get("id_token", ""), client_id="console", post_logout_redirect_uri=callback)))
            assert status == 302 and headers.get("Location") == callback, "logout HTTP " + str(status) + ", callback not registered"
            users(401)
        check("registered logout callback and revoked access", logout)

        def mfa_enrollment():
            run(pg + [database, "-At"], "UPDATE tenants SET auth_policy=jsonb_set(auth_policy,'{require_mfa}','true'), policy_version=policy_version+1 WHERE id='t-bootstrap';")
            cookies.clear()
            status, headers, body = request(auth + "/api/v1/auth/login",
                dict(identifier="admin", password=password), tenant_headers)
            assert status == 401 and body["error"]["code"] == "MFA_ENROLLMENT_REQUIRED", "first MFA login did not enter enrollment"
            assert not headers.get("Set-Cookie"), "uncompleted MFA created a full session"
            token = body["error"]["details"]["mfa_token"]
            status, _, body = request(auth + "/api/v1/auth/mfa/enroll", {"mfa_token": token}, tenant_headers)
            assert status == 200, "MFA enrollment HTTP " + str(status)
            secret = body["data"]["secret"]
            key = base64.b32decode(secret + "=" * (-len(secret) % 8))
            digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
            offset = digest[-1] & 15
            code = str((struct.unpack(">I", digest[offset:offset+4])[0] & 0x7fffffff) % 1000000).zfill(6)
            status, _, _ = request(auth + "/api/v1/auth/mfa/confirm", dict(mfa_token=token, code=code), tenant_headers)
            assert status == 200 and list(cookies), "MFA confirmation did not complete authentication"
            authorize()
            exchange()
            users()
        check("first MFA enrollment proceeds to console authorization", mfa_enrollment)
        return 1 if failed else 0
    finally:
        cleanup_errors = []
        for name in reversed(containers):
            try:
                if run(["docker", "ps", "-a", "--filter", "name=^" + name + "$", "--format", "{{.Names}}"]).strip():
                    run(["docker", "rm", "-f", name])
            except Exception:
                cleanup_errors.append(name)
        try:
            run(pg + ["postgres", "-c", "DROP DATABASE IF EXISTS " + database + " WITH (FORCE)"])
        except Exception:
            cleanup_errors.append(database)
        finally:
            scratch.cleanup()
        if cleanup_errors:
            raise RuntimeError("isolated resource cleanup failed: " + ", ".join(cleanup_errors))
        print("PASS isolated resources removed", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
