// 控制台写模块深接口契约测试：直接经 AdminWriteModule.write(intent, params) + HttpTransport
// 验证生成契约全覆盖、HTTP 方法保真（含 webhook PUT）、一次性密钥揭示、集合失效与 api.ts 只读锁。

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { INTENTS, ROUTES } from "./admin-contract.generated.ts";
import { t } from "./i18n/index.ts";
import { IAMError } from "./console-error.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { writeTarget } from "./write-pending.ts";
import { createAdminWriteModule } from "./write-transaction.ts";
import {
  WRITE_REGISTRY,
  buildWriteSpec,
  createHttpWritePort,
  invalidatedCollections,
  type HttpTransport,
} from "./write-registry.ts";
import type { WriteIntent } from "./write-ports.ts";

interface RecordedCall {
  method: string;
  endpoint: string;
  body: unknown;
}

function harness(options: { connected?: boolean; respond?: (call: RecordedCall) => unknown } = {}) {
  const calls: RecordedCall[] = [];
  const effects = createMemoryEffects();
  const transport: HttpTransport = async <T = unknown>(endpoint: string, init?: RequestInit): Promise<T> => {
    const call: RecordedCall = {
      method: init?.method ?? "GET",
      endpoint,
      body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    return (options.respond ? options.respond(call) : { ok: true }) as T;
  };
  const mod = createAdminWriteModule({
    isConnected: () => options.connected ?? true,
    effects,
    http: createHttpWritePort(transport),
  });
  return { mod, calls, effects };
}

test("WRITE_REGISTRY 与生成的 INTENTS 100% 一一对齐，无遗漏或孤立条目", () => {
  const declared = Object.keys(INTENTS).sort();
  const registered = Object.keys(WRITE_REGISTRY).sort();
  assert.deepEqual(registered, declared);

  for (const intent of declared as WriteIntent[]) {
    const decl = INTENTS[intent];
    const entry = WRITE_REGISTRY[intent] as { invalidates: readonly string[]; request?: unknown };
    assert.ok(Array.isArray(entry.invalidates), `${intent}: invalidates must be array`);
    if (decl.localOnly) {
      assert.equal(decl.routeID, null, `${intent}: localOnly must have null routeID`);
      assert.equal(entry.request, undefined, `${intent}: localOnly must not declare request`);
      assert.deepEqual(entry.invalidates, [], `${intent}: localOnly must not invalidate collections`);
    } else {
      assert.ok(decl.routeID && decl.routeID in ROUTES, `${intent}: routeID must exist in ROUTES`);
      assert.equal(typeof entry.request, "function", `${intent}: live intent must declare request`);
      assert.ok(entry.invalidates.length > 0, `${intent}: live intent must declare affected collections`);
    }
  }
});

test("全部 7 个曾绕过 api.ts 的写操作经统一 seam 发送精确契约方法与路径并触发精准失效", async () => {
  const { mod, calls, effects } = harness({
    respond: (call) => {
      if (call.endpoint.endsWith("/secret")) {
        return { client_id: "billing-rp", client_secret: "sec_rotated_once" };
      }
      return { ok: true };
    },
  });

  // 1) WEBHOOK_UPDATE 全量编辑必须走契约声明的 PUT（修复原 api.ts 手写 PATCH 缺陷）
  const whFull = await mod.write("WEBHOOK_UPDATE", {
    id: "wh-1",
    url: "https://hooks.example.com/v2",
    events: ["domain.changed", "audit.*"],
    secret: "new-hmac-secret",
  });
  assert.equal(whFull.ok, true);

  // 2) APP_SECRET_ROTATE 经 revealCredential 揭示一次性密钥，不再由页面重复建弹窗
  const rotated = await mod.write("APP_SECRET_ROTATE", { id: "app-1" });
  assert.equal(rotated.ok, true);
  assert.equal(effects.revealed.length, 1);
  assert.equal(effects.revealed[0].value, "sec_rotated_once");

  // 3) ORG_MOVE / ORG_MEMBERSHIP_STATUS / ROLE_DELETE / ROLE_DELEGATION_*
  assert.equal((await mod.write("ORG_MOVE", { id: "org-2", parentId: "org-1" })).ok, true);
  assert.equal((await mod.write("ORG_MEMBERSHIP_STATUS", { orgId: "org-1", membershipId: "mem-9", status: "suspended" })).ok, true);
  assert.equal((await mod.write("ROLE_DELETE", { id: "role-7" })).ok, true);
  assert.equal((await mod.write("ROLE_DELEGATION_PUBLISH", {
    delegateBindingId: "bind-1", roleId: "role-2", orgId: "org-1", inherit: true,
  })).ok, true);
  assert.equal((await mod.write("ROLE_DELEGATION_REVOKE", { id: "del-3" })).ok, true);

  assert.deepEqual(calls, [
    {
      method: ROUTES.updateWebhook.method,
      endpoint: "/api/v1/webhooks/wh-1",
      body: { url: "https://hooks.example.com/v2", events: ["domain.changed", "audit.*"], secret: "new-hmac-secret" },
    },
    { method: ROUTES.rotateAppSecret.method, endpoint: "/api/v1/apps/app-1/secret", body: undefined },
    { method: ROUTES.moveOrg.method, endpoint: "/api/v1/orgs/org-2/move", body: { parent_id: "org-1" } },
    { method: ROUTES.setMembershipStatus.method, endpoint: "/api/v1/orgs/org-1/users/mem-9/status", body: { status: "suspended" } },
    { method: ROUTES.deleteRole.method, endpoint: "/api/v1/roles/role-7", body: undefined },
    {
      method: ROUTES.publishDelegation.method,
      endpoint: "/api/v1/role-delegations",
      body: { delegate_binding_id: "bind-1", role_id: "role-2", org_id: "org-1", inherit: true },
    },
    { method: ROUTES.revokeDelegation.method, endpoint: "/api/v1/role-delegations/del-3", body: undefined },
  ]);
  assert.equal(calls[0].method, "PUT");

  assert.deepEqual(effects.invalidatedCollections, [
    ["webhooks"],
    ["apps"],
    ["orgs"],
    ["users", "orgs"],
    ["roles", "users"],
    ["roles"],
    ["roles"],
  ]);
});

test("ORG_MOVE 命中深度上限时走本地化错误文案而不暴露原始 err.message", async () => {
  const { mod, effects } = harness({
    respond: () => { throw new IAMError("raw backend msg", "ORG_DEPTH_LIMIT", { max: 5 }); },
  });
  const res = await mod.write("ORG_MOVE", { id: "org-9", parentId: "org-8" });
  assert.equal(res.ok, false);
  assert.equal(res.code, "ORG_DEPTH_LIMIT");
  assert.ok(effects.notices[0].text.includes("5 层"), effects.notices[0].text);
  assert.ok(!effects.notices[0].text.includes("raw backend msg"));
});

test("USER_PASSWORD_RESET 自动生成强密码并仅在服务端成功后揭示一次", async () => {
  const { mod, calls, effects } = harness();
  const res = await mod.write("USER_PASSWORD_RESET", { id: "u1" });
  assert.equal(res.ok, true);
  assert.equal(calls.length, 1);
  const sent = (calls[0].body as { new_password?: string }).new_password;
  assert.ok(sent && sent.length >= 16);
  assert.equal(effects.revealed.length, 1);
  assert.equal(effects.revealed[0].value, sent);

  const anon = harness({ connected: false });
  const blocked = await anon.mod.write("USER_PASSWORD_RESET", { id: "u1" });
  assert.equal(blocked.ok, false);
  assert.equal(anon.calls.length, 0);
  assert.equal(anon.effects.revealed.length, 0);
});

test("动态 label、localOnly 拒绝与行级 writeTarget 解析保持正确", async () => {
  const { mod, calls, effects } = harness();
  await mod.write("USER_STATUS", { id: "u1", status: "disabled" });
  await mod.write("USER_STATUS", { id: "u1", status: "active" });
  assert.ok(effects.notices[0].text.startsWith(t("users.disableAccount")));
  assert.ok(effects.notices[1].text.startsWith(t("users.enableAccount")));

  const localRes = await mod.write("IDP_TEST", { key: "corp" });
  assert.equal(localRes.ok, false);
  assert.equal(localRes.code, "FEATURE_UNAVAILABLE");
  assert.equal(calls.length, 2);

  const memSpec = buildWriteSpec("ORG_MEMBERSHIP_STATUS", { orgId: "o1", membershipId: "m42", status: "suspended" });
  assert.equal(writeTarget(memSpec), "m42");
  assert.deepEqual(invalidatedCollections("PERMISSION_DELETE"), ["permissions", "roles"]);
});

test("api.ts 保持严格只读（不含任何 POST/PUT/PATCH/DELETE 写方法）", () => {
  const src = readFileSync(new URL("./api.ts", import.meta.url), "utf8");
  assert.doesNotMatch(src, /method:\s*["'](POST|PUT|PATCH|DELETE)["']/i, "所有写请求必须经由 write-registry.ts");
});
