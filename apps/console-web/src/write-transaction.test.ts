import assert from "node:assert/strict";
import { test } from "node:test";
import { createAdminWriteModule } from "./write-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createRecordingHttpPort } from "./memory-write-ports.ts";
import { IAMError } from "./console-error.ts";
import type { OneTimeCredential, WriteSpec } from "./write-ports.ts";

function harness(connected = true) {
  const effects = createMemoryEffects();
  const http = createRecordingHttpPort();
  return { effects, http, write: createAdminWriteModule({ isConnected: () => connected, effects, http }) };
}
const createOrg: WriteSpec = {
  intent: "ORG_CREATE", label: "创建组织", params: { name: "研发", code: "rd" },
  refresh: "server", localOnly: false,
};
test("anonymous writes are rejected without contacting the server or reporting success", async () => {
  const { effects, http, write } = harness(false);
  const result = await write.execute(createOrg);
  assert.equal(result.ok, false);
  assert.equal(result.code, "LOGIN_REQUIRED");
  assert.deepEqual(http.intents, []);
  assert.equal(effects.invalidations, 0);
  assert.equal(effects.notices[0].tone, "error");
});
test("authenticated writes use the server and refresh only after success", async () => {
  const { effects, http, write } = harness();
  http.respondWith(() => ({ id: "server-org" }));
  const result = await write.execute(createOrg);
  assert.equal(result.ok, true);
  assert.equal(result.code, "ORG_CREATE.OK");
  assert.deepEqual(result.value, { id: "server-org" });
  assert.deepEqual(http.intents, ["ORG_CREATE"]);
  assert.equal(effects.invalidations, 1);
});
test("unsupported operations fail even if the caller clears the localOnly flag", async () => {
  const { effects, http, write } = harness();
  const result = await write.execute({
    intent: "IDP_TEST", label: "连接测试", params: { key: "corp" },
    refresh: "none", localOnly: false,
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, "FEATURE_UNAVAILABLE");
  assert.deepEqual(http.intents, []);
  assert.equal(effects.invalidations, 0);
  assert.deepEqual(effects.revealed, []);
});
test("a caller can disable a supported operation without simulating a successful write", async () => {
  const { http, write } = harness();
  const result = await write.execute({ ...createOrg, localOnly: true });
  assert.equal(result.ok, false);
  assert.equal(result.code, "FEATURE_UNAVAILABLE");
  assert.deepEqual(http.intents, []);
});
test("credentials are exposed only after a successful authenticated server response", async () => {
  const credential: OneTimeCredential = { label: "Token", value: "test-token", hint: "保存" };
  const spec: WriteSpec = {
    intent: "SCIM_TOKEN_CREATE", label: "创建 Token", params: { name: "hr" },
    refresh: "server", localOnly: false, onCredential: () => credential,
  };
  const anonymous = harness(false);
  await anonymous.write.execute(spec);
  assert.deepEqual(anonymous.effects.revealed, []);
  const authenticated = harness();
  const result = await authenticated.write.execute(spec);
  assert.equal(result.ok, true);
  assert.deepEqual(authenticated.effects.revealed, [credential]);
});
test("role permission conflict reloads the baseline without claiming success", async () => {
  const { effects, http, write } = harness();
  http.respondWith(() => { throw new IAMError("reload before saving", "CONFLICT"); });
  const result = await write.execute({ intent: "ROLE_PERMISSIONS_SET", label: "保存角色权限", params: { id: "r1", current: ["a"], permissions: ["b"] }, refresh: "server", localOnly: false });
  assert.equal(result.ok, false);
  assert.equal(result.code, "CONFLICT");
  assert.equal(effects.invalidations, 1);
  assert.deepEqual(effects.invalidatedCollections, [["roles"]]);
  assert.equal(effects.notices[0].tone, "error");
  assert.equal(result.value, null);
});

test("successful writes invalidate only the collections affected by the intent", async () => {
  const appCreate: WriteSpec = {
    intent: "APP_CREATE", label: "注册应用", params: {} as never,
    refresh: "server", localOnly: false,
  };
  const { effects, write } = harness();
  await write.execute(appCreate);
  assert.deepEqual(effects.invalidatedCollections, [["apps"]]);

  const bindingAdd: WriteSpec = {
    intent: "ROLE_BINDING_ADD", label: "添加成员", params: {} as never,
    refresh: "server", localOnly: false,
  };
  const second = harness();
  await second.write.execute(bindingAdd);
  assert.deepEqual(second.effects.invalidatedCollections, [["roles", "users"]]);
});

test("server failure preserves the error code and does not refresh or expose credentials", async () => {
  const { effects, http, write } = harness();
  http.respondWith(() => { throw new IAMError("权限不足", "FORBIDDEN"); });
  const result = await write.execute(createOrg);
  assert.equal(result.ok, false);
  assert.equal(result.code, "FORBIDDEN");
  assert.equal(effects.invalidations, 0);
  assert.deepEqual(effects.revealed, []);
});

test("depth limit failure reports the actionable limit instead of the backend message", async () => {
  const { effects, http, write } = harness();
  http.respondWith(() => { throw new IAMError("org depth limit exceeded", "ORG_DEPTH_LIMIT", { max: 5 }); });
  const result = await write.execute(createOrg);
  assert.equal(result.ok, false);
  assert.equal(result.code, "ORG_DEPTH_LIMIT");
  assert.equal(
    effects.notices[0].text,
    "创建组织失败：组织层级最多支持 5 层，请选择层级更浅的上级组织后重试。",
  );
});
