import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createFetchClient, jsonError, jsonOK } from "./test-fetch-client.ts";

const login = { kind: "login" as const, identifier: "alice@example.com", password: "pw", sso: true };
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

test("discovery binds login, enrollment, confirmation and PAR to one tenant despite client replacement", async t => {
  const config = deferred<Response>();
  const policyRequested = deferred<void>();
  const env = createFetchClient({
    "/api/v1/public/tenant-discovery": () => jsonOK({ tenant_id: "t2" }),
    "/api/v1/public/tenants/t2/config": () => { policyRequested.resolve(); return config.promise; },
    "/api/v1/auth/login": () => jsonError("MFA_ENROLLMENT_REQUIRED", "enroll", { mfa_token: "first", available_factors: ["totp"] }, 401),
  });
  t.after(env.restore);
  let client = env.client;
  const effects = createMemoryEffects();
  const tenants: string[] = [];
  const tx = createAuthTransaction(() => client, effects, { onTenantResolved: id => tenants.push(id) });
  tx.enterScreen("login");
  const pending = tx.submit(login);
  assert.equal(tx.state.busy, true);
  // Allow discovery to reach the blocked policy read.
  await policyRequested.promise;
  assert.deepEqual(tenants, []);
  assert.ok(!env.calls.some(call => call.path.endsWith("/login")));
  config.resolve(jsonOK({ auth: { sso_enabled: false } }));
  assert.equal((await pending).status, "mfa-required");
  assert.deepEqual(tenants, ["t2"]);
  client = env.client.forTenant("t3");
  tx.enterScreen("mfa");
  assert.equal(tx.state.challenge?.token, "first");
  assert.equal((await tx.submit({ kind: "mfaEnroll" })).status, "success");
  assert.equal((await tx.submit({ kind: "mfaConfirm", code: "123456" })).status, "success");
  for (const path of ["/api/v1/auth/login", "/api/v1/auth/mfa/enroll", "/api/v1/auth/mfa/confirm"]) {
    assert.equal(env.calls.find(call => call.path === path)?.tenantID, "t2", path);
  }
  assert.ok(env.calls.some(call => call.path === "/t/t2/oauth2/par"));
  assert.ok(effects.assigns[0].includes("/t/t2/oauth2/authorize?"));
  assert.equal(tx.state.challenge, null);
  assert.equal(tx.state.enrollment, null);
});

test("explicit tenant remains sticky through factor verification and authorization", async t => {
  const env = createFetchClient({
    "/api/v1/sso/login": () => jsonError("NEEDS_MFA", "factor", { mfa_token: "factor" }, 401),
  });
  t.after(env.restore);
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects, { onTenantResolved: () => { throw new Error("explicit tenant must skip discovery"); } });
  await tx.submit({ ...login, tenantID: "locked" });
  await tx.submit({ kind: "mfa", code: "123456" });
  assert.equal(env.calls.find(call => call.path === "/api/v1/auth/mfa/verify")?.tenantID, "locked");
  assert.ok(effects.assigns[0].includes("/t/locked/oauth2/authorize?"));
  assert.ok(!env.calls.some(call => call.path.includes("tenant-discovery")));
});

test("captcha retry reuses discovery while a changed email discovers a new tenant", async t => {
  let discovered = 0;
  let attempts = 0;
  const env = createFetchClient({
    "/api/v1/public/tenant-discovery": () => jsonOK({ tenant_id: `t${++discovered + 1}` }),
    "/api/v1/public/tenants/*": () => jsonOK({ auth: { sso_enabled: true } }),
    "/api/v1/sso/login": () => ++attempts === 1
      ? jsonError("CAPTCHA_REQUIRED", "captcha", { kinds: ["behavior"] })
      : jsonError("NEEDS_MFA", "factor", { mfa_token: `factor${attempts}` }, 401),
  });
  t.after(env.restore);
  const tx = createAuthTransaction(env.client, createMemoryEffects(), { onTenantResolved() {} });
  assert.equal((await tx.submit(login)).status, "captcha-required");
  assert.equal((await tx.submit({ ...login, captcha: { id: "answer", text: "ok" } })).status, "mfa-required");
  assert.equal(discovered, 1);
  await tx.submit({ ...login, identifier: "bob@other.example" });
  assert.equal(discovered, 2);
  assert.deepEqual(env.calls.filter(call => call.path === "/api/v1/sso/login").map(call => call.tenantID), ["t2", "t2", "t3"]);
});

test("discovery and policy errors fail without login, fallback or unsafe server messages", async t => {
  const env = createFetchClient();
  t.after(env.restore);
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects, { onTenantResolved: () => { throw new Error("unconfirmed tenant"); } });
  env.on("/api/v1/public/tenant-discovery", () => jsonError("TENANT_NOT_FOUND", "private detail", undefined, 404));
  assert.deepEqual(await tx.submit(login), { status: "failed", error: { code: "TENANT_NOT_FOUND", key: "login.tenantNotFound" } });
  env.on("/api/v1/public/tenant-discovery", () => jsonOK({ tenant_id: "t2" }));
  env.on("/api/v1/public/tenants/t2/config", () => jsonError("STATE_UNAVAILABLE", "private detail", undefined, 503));
  assert.deepEqual(await tx.submit(login), { status: "failed", error: { code: "STATE_UNAVAILABLE", key: "login.error.serviceUnavailable" } });
  assert.ok(!env.calls.some(call => call.path.endsWith("/login")));
  assert.deepEqual(effects.assigns, []);
});

for (const response of [
  () => jsonOK({ user_id: "u1" }),
  () => jsonError("NEEDS_MFA", "factor", { mfa_token: "late" }, 401),
  () => jsonError("EMAIL_VERIFICATION_REQUIRED", "verify", undefined, 403),
  () => jsonError("CAPTCHA_REQUIRED", "captcha", { kinds: ["behavior"] }),
  () => jsonError("STATE_UNAVAILABLE", "down", undefined, 503),
]) {
  test(`reset preserves in-flight exclusion and ignores late response ${response().status}`, async t => {
    const gate = deferred<Response>();
    const env = createFetchClient({ "/api/v1/sso/login": () => gate.promise });
    t.after(env.restore);
    const effects = createMemoryEffects();
    const tx = createAuthTransaction(env.client, effects);
    tx.enterScreen("login");
    const pending = tx.submit(login);
    tx.reset();
    tx.enterScreen("register");
    assert.equal(tx.state.busy, true);
    assert.equal((await tx.submit({ kind: "register", email: "a@example.com", password: "pw" })).status, "ignored");
    assert.equal((await tx.continueAuthorization()).status, "ignored");
    gate.resolve(response());
    assert.equal((await pending).status, "ignored");
    assert.equal(tx.state.busy, false);
    assert.equal(tx.state.error, null);
    assert.equal(tx.state.challenge, null);
    assert.equal(tx.state.screen, null);
    assert.deepEqual(effects.assigns, []);
    assert.deepEqual(effects.navigations, []);
    assert.equal((await tx.submit({ kind: "register", email: "a@example.com", password: "pw" })).status, "success");
  });
}

test("screen change during discovery stops policy, login and tenant effects", async t => {
  const gate = deferred<Response>();
  const env = createFetchClient({ "/api/v1/public/tenant-discovery": () => gate.promise });
  t.after(env.restore);
  const tx = createAuthTransaction(env.client, createMemoryEffects(), { onTenantResolved: () => { throw new Error("late tenant"); } });
  tx.enterScreen("login");
  const pending = tx.submit(login);
  tx.enterScreen("forgot-password");
  gate.resolve(jsonOK({ tenant_id: "t2" }));
  assert.equal((await pending).status, "ignored");
  assert.equal(env.calls.length, 1);
});

test("screen change during PAR suppresses authorization redirect", async t => {
  const gate = deferred<Response>();
  const env = createFetchClient({ "/t/t1/oauth2/par": () => gate.promise });
  t.after(env.restore);
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  tx.enterScreen("login");
  const pending = tx.continueAuthorization();
  tx.enterScreen("forgot-password");
  gate.resolve(new Response(JSON.stringify({ request_uri: "urn:test", expires_in: 60 }), { status: 201, headers: { "Content-Type": "application/json" } }));
  assert.equal((await pending).status, "ignored");
  assert.deepEqual(effects.assigns, []);
});

test("confirmation rotates factors while keeping restricted purpose and enrollment, then clears an exhausted challenge", async t => {
  const env = createFetchClient({
    "/api/v1/sso/login": () => jsonError("MFA_ENROLLMENT_REQUIRED", "enroll", { mfa_token: "first", available_factors: ["totp"] }, 401),
    "/api/v1/auth/mfa/confirm": () => jsonError("STATE_UNAVAILABLE", "private detail", { mfa_token: "retry", purpose: "login", available_factors: ["webauthn"] }, 503),
  });
  t.after(env.restore);
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  await tx.submit(login);
  await tx.submit({ kind: "mfaEnroll" });
  const enrollment = tx.state.enrollment;
  assert.deepEqual(await tx.submit({ kind: "mfaConfirm", code: "123456" }), { status: "failed", error: { code: "STATE_UNAVAILABLE", key: "login.error.serviceUnavailable" } });
  assert.deepEqual(tx.state.challenge, { token: "retry", origin: "ssoLogin", purpose: "enroll", availableFactors: ["webauthn"] });
  assert.equal(tx.state.enrollment, enrollment);
  assert.equal(tx.state.screen, "enroll");
  env.on("/api/v1/auth/mfa/confirm", () => jsonError("INVALID_MFA_CHALLENGE", "exhausted", undefined, 401));
  await tx.submit({ kind: "mfaConfirm", code: "123456" });
  assert.equal(tx.state.challenge, null);
  assert.equal(tx.state.enrollment, null);
  assert.equal(tx.state.screen, null);
  assert.deepEqual(effects.assigns, []);
});

test("transaction navigation preserves sent screen and repeated screen binding is idempotent", async t => {
  const env = createFetchClient({ "/api/v1/sso/login": () => jsonError("EMAIL_VERIFICATION_REQUIRED", "verify", undefined, 403) });
  t.after(env.restore);
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  tx.enterScreen("login");
  await tx.submit(login);
  tx.enterScreen("verify-email");
  tx.enterScreen("verify-email");
  assert.equal(tx.state.screen, "sent");
  tx.enterScreen("login");
  assert.equal(tx.state.screen, null);
});
