import assert from "node:assert/strict";
import { test } from "node:test";
import { createAdminWriteModule } from "./write-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { IAMError } from "./console-error.ts";
import type { HttpTransport } from "./write-ports.ts";

function harness(connected = true, respond: () => unknown = () => ({ id: "server-org" })) {
  const effects = createMemoryEffects();
  const calls: string[] = [];
  const transport: HttpTransport = async <T>(endpoint: string) => { calls.push(endpoint); return await respond() as T; };
  return { effects, calls, mod: createAdminWriteModule({ isConnected: () => connected, effects, transport }) };
}

test("login and unsupported operations are rejected before transport", async () => {
  const anonymous = harness(false);
  assert.equal((await anonymous.mod.write("ORG_CREATE", { name: "研发", code: "rd" })).code, "LOGIN_REQUIRED");
  assert.deepEqual(anonymous.calls, []);
  const authenticated = harness();
  assert.equal((await authenticated.mod.write("IDP_TEST", { key: "corp" })).code, "FEATURE_UNAVAILABLE");
  assert.deepEqual(authenticated.calls, []);
});

test("successful writes invalidate and failed writes preserve errors", async () => {
  const success = harness();
  assert.equal((await success.mod.write("ORG_CREATE", { name: "研发", code: "rd" })).ok, true);
  assert.deepEqual(success.effects.invalidatedCollections, [["orgs"]]);
  const failed = harness(true, () => { throw new IAMError("reload", "CONFLICT"); });
  const result = await failed.mod.write("ROLE_PERMISSIONS_SET", { id: "r1", current: ["a"], permissions: ["b"] });
  assert.equal(result.code, "CONFLICT");
  assert.deepEqual(failed.effects.invalidatedCollections, [["roles"]]);
  assert.deepEqual(failed.effects.revealed, []);
});


test("credentials are revealed only after a successful authenticated write", async () => {
  const anonymous = harness(false, () => ({ token: "secret" }));
  await anonymous.mod.write("SCIM_TOKEN_CREATE", { name: "hr" });
  assert.deepEqual(anonymous.effects.revealed, []);
  const failed = harness(true, () => { throw new IAMError("denied", "FORBIDDEN"); });
  await failed.mod.write("SCIM_TOKEN_CREATE", { name: "hr" });
  assert.deepEqual(failed.effects.revealed, []);
  assert.equal(failed.effects.invalidations, 0);
  const success = harness(true, () => ({ token: "secret" }));
  await success.mod.write("SCIM_TOKEN_CREATE", { name: "hr" });
  assert.equal(success.effects.revealed[0]?.value, "secret");
});
