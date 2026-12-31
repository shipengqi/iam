// 控制台读取深模块的契约：依赖顺序、部分失败、角色权限错误与定向重试。

import assert from "node:assert/strict";
import { test } from "node:test";
import { IAMError } from "./console-error.ts";
import { createConsoleReadModule, type ConsoleReadPort } from "./console-read.ts";
import { fixtureData } from "./test-fixtures/data.ts";

function memoryPort(calls: string[], overrides: Partial<ConsoleReadPort> = {}): ConsoleReadPort {
  const snapshot = fixtureData();
  return {
    async loadOrgs() { calls.push("orgs"); return snapshot.orgs; },
    async loadUsers() { calls.push("users"); return snapshot.users; },
    async loadPermissions() { calls.push("permissions"); return snapshot.permissions; },
    async loadProviders() { calls.push("providers"); return snapshot.providers; },
    async loadScimTokens() { calls.push("scimTokens"); return snapshot.scimTokens; },
    async loadWebhooks() { calls.push("webhooks"); return snapshot.webhooks; },
    async loadApps() { calls.push("apps"); return snapshot.apps; },
    async loadBranding() { calls.push("branding"); return snapshot.branding; },
    async loadOverview() { calls.push("audit"); return {
      users: snapshot.users.length, active: 1, mfa: 1, passkey: 0,
      auditTotal: 2, auditSuccess: 1, auditFailure: 1,
      trends: [{ date: "2026-12-02", events: 1 }, { date: "2026-12-03", events: 1 }],
      topActions: [],
    }; },
    async loadRecentActivity() { calls.push("activities"); return snapshot.activities; },
    async loadPending() { calls.push("pending"); return snapshot.pending; },
    async loadBindings() { calls.push("bindings"); return snapshot.roles.flatMap((role) => role.bindings); },    async loadRoles() { calls.push("roles"); return snapshot.roles; },
    ...overrides,
  };
}

test("initial failures publish empty data and per-collection errors together", async () => {
  const module = createConsoleReadModule(memoryPort([], {
    async loadUsers() { throw new IAMError("unavailable", "STATE_UNAVAILABLE"); },
    async loadOrgs() { throw new IAMError("unavailable", "STATE_UNAVAILABLE"); },
  }));
  await module.connect("t1");
  const result = module.snapshot();
  assert.deepEqual(result.data.users, []);
  assert.deepEqual(result.data.orgs, []);
  assert.deepEqual(result.data.roles, []);
  assert.equal(result.origins.users, "unavailable");
  assert.equal(result.errors.users?.code, "STATE_UNAVAILABLE");
  assert.equal(result.origins.apps, "live");
  assert.deepEqual(result.loading, []);
});

test("overview stays a summary and base reads precede the role join", async () => {
  const calls: string[] = [];
  const module = createConsoleReadModule(memoryPort(calls));
  const publications: ReturnType<typeof module.snapshot>[] = [];
  const unsubscribe = module.subscribe(() => publications.push(module.snapshot()));
  await module.connect("t1");
  unsubscribe();
  const result = module.snapshot();
  for (const collection of ["users", "orgs", "permissions"]) assert.ok(calls.indexOf(collection) < calls.indexOf("bindings"));
  assert.ok(calls.indexOf("bindings") < calls.indexOf("roles"));
  assert.deepEqual(result.data.audit, []);
  assert.equal(result.data.overview?.auditTotal, 2);
  assert.equal(result.data.activities.length, fixtureData().activities.length);
  assert.equal(result.origins.activities, "live");
  assert.equal(result.data.pending.length, fixtureData().pending.length);
  assert.equal(result.origins.pending, "live");
  assert.equal(result.data.roles.length, fixtureData().roles.length);
  assert.equal(result.origins.roles, "live");
  assert.equal(result.data.tenant.key, "t1");
  assert.ok(publications.every((state) => state.origins.roles !== "live" || state.data.roles.length > 0));
  assert.equal(publications.filter((state) => state.origins.roles === "live").length, 1);
  assert.strictEqual(module.snapshot(), result, "snapshot reference is stable until publication");
});

test("recent activity failure stays on its own collection and keeps the summary", async () => {
  const module = createConsoleReadModule(memoryPort([], {
    async loadRecentActivity() { throw new IAMError("audit down", "AUDIT_EVENTS.LOAD_FAILED"); },
  }));
  await module.connect("t1");
  const result = module.snapshot();
  // 摘要与活动是两条独立事实：活动读不到不能连累已成功的 overview 摘要。
  assert.equal(result.data.overview?.auditTotal, 2);
  assert.deepEqual(result.data.activities, []);
  assert.equal(result.origins.audit, "live");
  assert.equal(result.origins.activities, "unavailable");
  assert.equal(result.errors.activities?.code, "AUDIT_EVENTS.LOAD_FAILED");
  assert.equal(result.errors.audit, undefined);
});

test("a role permission failure keeps prior data, and targeted retry preserves unrelated errors", async () => {  const calls: string[] = [];
  let failRoles = false;
  const module = createConsoleReadModule(memoryPort(calls, {
    async loadApps() { throw new IAMError("apps down", "APPS.LOAD_FAILED"); },
    async loadRoles() { calls.push("roles"); if (failRoles) throw new IAMError("roles down", "ROLE_PERMISSIONS.LOAD_FAILED"); return fixtureData().roles; },
  }));
  await module.connect("t1");
  const previous = module.snapshot().data.roles;
  failRoles = true; calls.length = 0;
  await module.retry(["roles"]);
  assert.deepEqual(calls, ["bindings", "roles"]);
  assert.strictEqual(module.snapshot().data.roles, previous);
  assert.equal(module.snapshot().origins.roles, "live", "retained data keeps its real server provenance");
  assert.equal(module.snapshot().errors.roles?.code, "ROLE_PERMISSIONS.LOAD_FAILED");
  failRoles = false;
  await module.retry(["roles"]);
  assert.equal(module.snapshot().errors.roles, undefined);
  assert.equal(module.snapshot().errors.apps?.code, "APPS.LOAD_FAILED");
});

test("retrying roles reloads unavailable dependencies before joining", async () => {
  const calls: string[] = [];
  let fail = true;
  const module = createConsoleReadModule(memoryPort(calls, {
    async loadUsers() { calls.push("users"); if (fail) throw new IAMError("users down", "USERS.LOAD_FAILED"); return fixtureData().users; },
  }));
  await module.connect("t1");
  assert.ok(!calls.includes("bindings"));
  assert.ok(module.snapshot().errors.roles);
  fail = false; calls.length = 0;
  await module.retry(["roles"]);
  assert.deepEqual(calls, ["users", "bindings", "roles"]);
  assert.equal(module.snapshot().origins.roles, "live");
  assert.equal(module.snapshot().errors.users, undefined);
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

test("overlapping retries carry unfinished collections and ignore late cancelled results", async () => {
  const old = deferred<ReturnType<typeof fixtureData>["users"]>();
  let count = 0;
  const leases: { released: boolean }[] = [];
  const module = createConsoleReadModule(memoryPort([], {
    loadUsers() { count++; return count === 1 ? old.promise : Promise.resolve(fixtureData().users); },
  }), () => { const lease = { released: false }; leases.push(lease); return () => { lease.released = true; }; });
  const first = module.connect("t1");
  await Promise.resolve(); await Promise.resolve();
  const second = module.retry(["apps"]);
  assert.equal(leases[0].released, true);
  await second;
  const latest = module.snapshot();
  assert.equal(latest.origins.users, "live");
  assert.equal(latest.origins.apps, "live");
  old.resolve([]); await first;
  assert.strictEqual(module.snapshot(), latest);
  assert.ok(leases.every((lease) => lease.released));
});

test("disconnect clears state and loading immediately and rejects late publication", async () => {
  const old = deferred<ReturnType<typeof fixtureData>["users"]>();
  let releases = 0;
  const module = createConsoleReadModule(memoryPort([], { loadUsers: () => old.promise }), () => () => { releases++; });
  const load = module.connect("t1");
  module.disconnect();
  const empty = module.snapshot();
  assert.deepEqual(empty.loading, []);
  assert.deepEqual(empty.errors, {});
  assert.deepEqual(empty.data.users, []);
  assert.equal(releases, 1);
  old.resolve(fixtureData().users); await load;
  assert.strictEqual(module.snapshot(), empty);
  assert.equal(releases, 1);
  await module.retry(["users"]);
  assert.strictEqual(module.snapshot(), empty);
});

test("invalidation reloads all read collections and leaves independent drafts alone", async () => {
  const calls: string[] = [];
  const module = createConsoleReadModule(memoryPort(calls));
  await module.connect("t1"); calls.length = 0;
  await module.retry(["policies", "abac", "orgMfa"]);
  assert.equal(calls.length, 0);
  await module.invalidate();
  for (const collection of ["orgs", "users", "permissions", "apps", "roles", "branding"]) assert.ok(calls.includes(collection));
});

test("scoped invalidation reloads only affected collections and keeps the rest", async () => {
  const calls: string[] = [];
  const module = createConsoleReadModule(memoryPort(calls));
  await module.connect("t1");
  const previousRoles = module.snapshot().data.roles;
  calls.length = 0;
  await module.invalidate(["users"]);
  assert.ok(calls.includes("users"));
  for (const collection of [
    "orgs", "permissions", "providers", "scimTokens", "webhooks", "apps", "branding",
    "audit", "activities", "pending", "bindings", "roles",
  ]) {
    assert.ok(!calls.includes(collection), `unrelated collection ${collection} must not reload`);
  }
  assert.strictEqual(module.snapshot().data.roles, previousRoles);
  assert.equal(module.snapshot().origins.users, "live");
});

test("scoped invalidation only reloads pages whose collection is affected", async () => {
  const module = createConsoleReadModule(memoryPort([]));
  let userCalls = 0;
  let roleCalls = 0;
  const users = module.page<number>(async () => {
    userCalls++;
    return { items: [userCalls], total: 1, offset: 0, limit: 50 };
  }, { q: "", offset: 0, limit: 50 }, "users");
  const roles = module.page<number>(async () => {
    roleCalls++;
    return { items: [roleCalls], total: 1, offset: 0, limit: 50 };
  }, { q: "", offset: 0, limit: 50 }, "roles");
  await module.connect("t1");
  const offUsers = users.subscribe(() => {});
  const offRoles = roles.subscribe(() => {});
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(userCalls, 1);
  assert.equal(roleCalls, 1);
  await module.invalidate(["users"]);
  assert.equal(userCalls, 2);
  assert.equal(roleCalls, 1, "unaffected role page must not reload");
  offUsers();
  offRoles();
});

interface NumberPage { items: number[]; total: number; offset: number; limit: number; }

test("page handle restarts after a simulated unmount/remount and ignores the cancelled result", async () => {
  const first = deferred<NumberPage>();
  let calls = 0;
  const module = createConsoleReadModule(memoryPort([]));
  const handle = module.page<number>(async () => {
    calls++;
    return calls === 1 ? first.promise : { items: [2], total: 1, offset: 0, limit: 50 };
  }, { q: "", offset: 0, limit: 50 });

  assert.equal(calls, 0, "未订阅时不应产生读取");
  const unsubscribe = handle.subscribe(() => {});
  assert.equal(calls, 1);
  assert.equal(handle.snapshot().loading, true);

  unsubscribe(); // StrictMode 的 simulated unmount
  const resubscribe = handle.subscribe(() => {}); // simulated remount
  assert.equal(calls, 2, "重新订阅必须重新启动读取");

  first.resolve({ items: [1], total: 1, offset: 0, limit: 50 });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(handle.snapshot().loading, false);
  assert.deepEqual(handle.snapshot().items, [2], "被取消的旧结果不能覆盖新快照");
  resubscribe();
});

test("invalidation only reloads pages that are still subscribed", async () => {
  let calls = 0;
  const module = createConsoleReadModule(memoryPort([]));
  const handle = module.page<number>(async () => {
    calls++;
    return { items: [calls], total: 1, offset: 0, limit: 50 };
  }, { q: "", offset: 0, limit: 50 });
  await module.connect("t1");
  const unsubscribe = handle.subscribe(() => {});
  calls = 0;
  await module.invalidate();
  assert.equal(calls, 1);
  unsubscribe();
  await module.invalidate();
  assert.equal(calls, 1, "退订后的页面不应继续接收失效扇出");
});

test("reload takes the projection supplied with it and keeps it for later fan-outs", async () => {
  // FE-02 的回归点：同一查询下参考数据变了，重读必须用新投影，
  // 而不是句柄创建时闭包捕获的旧数组。
  const calls: string[] = [];
  const module = createConsoleReadModule(memoryPort([]));
  const projection = (tag: string, permissions: readonly string[]) => async () => {
    calls.push(`${tag}:${permissions.join(",")}`);
    return { items: [`${tag}:${permissions.length}`], total: 1, offset: 0, limit: 50 };
  };
  const handle = module.page<string>(projection("stale", []), { q: "", offset: 0, limit: 50 });
  const unsubscribe = handle.subscribe(() => {});
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.deepEqual(calls, ["stale:"]);
  assert.deepEqual(handle.snapshot().items, ["stale:0"]);

  await handle.reload(projection("fresh", ["read", "write"]));
  assert.deepEqual(calls, ["stale:", "fresh:read,write"]);
  assert.deepEqual(handle.snapshot().items, ["fresh:2"]);
  assert.equal(handle.snapshot().loading, false);

  await module.invalidate();
  assert.deepEqual(calls, ["stale:", "fresh:read,write", "fresh:read,write"], "失效扇出必须沿用最近一次投影");
  assert.deepEqual(handle.snapshot().items, ["fresh:2"]);
  unsubscribe();
});

test("a page read receives its query as given, with the limit normalized", async () => {
  const seen: unknown[] = [];
  const module = createConsoleReadModule(memoryPort([]));
  const handle = module.page<string>(async (query) => {
    seen.push(query);
    return { items: [], total: 0, offset: query.offset ?? 0, limit: query.limit ?? 50 };
  }, { q: "adm", roleId: "role-1", offset: 50 });
  const unsubscribe = handle.subscribe(() => {});
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.deepEqual(seen, [{ q: "adm", roleId: "role-1", offset: 50, limit: 50 }], "角色必须是查询的一部分");
  unsubscribe();
});

test("sub-resources invalidate by all declared dependencies and own loading leases", async () => {
  const module = createConsoleReadModule(memoryPort([]));
  const first = deferred<string>();
  let reads = 0;
  const handle = module.resource(() => ++reads === 1 ? first.promise : Promise.resolve("current"), ["users", "orgs"]);
  const unsubscribe = handle.subscribe(() => {});
  assert.ok(module.snapshot().loading.includes("users"));
  await module.invalidate(["orgs"]);
  assert.equal(reads, 2);
  assert.equal(handle.snapshot().data, "current");
  assert.deepEqual(module.snapshot().loading, []);
  first.resolve("stale");
  await Promise.resolve();
  assert.equal(handle.snapshot().data, "current");
  await module.invalidate(["apps"]);
  assert.equal(reads, 2);
  unsubscribe();
  await module.invalidate(["users"]);
  assert.equal(reads, 2);
});

test("a closed delivery resource rejects late responses and releases only its own loading", async () => {
  const module = createConsoleReadModule(memoryPort([]));
  const old = deferred<string>(), next = deferred<string>();
  const a = module.resource(() => old.promise, ["webhooks"]);
  const b = module.resource(() => next.promise, ["webhooks"]);
  const closeA = a.subscribe(() => {}), closeB = b.subscribe(() => {});
  closeA();
  assert.ok(module.snapshot().loading.includes("webhooks"));
  old.resolve("old hook");
  await Promise.resolve();
  assert.equal(a.snapshot().data, null);
  assert.ok(module.snapshot().loading.includes("webhooks"));
  next.resolve("new hook");
  await Promise.resolve();
  assert.equal(b.snapshot().data, "new hook");
  assert.deepEqual(module.snapshot().loading, []);
  closeB();
});

test("branding shares its initial read and accepts write echoes without another GET", async () => {
  const calls: string[] = [];
  const module = createConsoleReadModule(memoryPort(calls));
  const editorRead = module.readBranding();
  await module.connect("t1");
  await editorRead;
  assert.equal(calls.filter(call => call === "branding").length, 1);
  await module.readBranding();
  const confirmed = { ...fixtureData().branding, productName: "confirmed", draftVersion: 9 };
  await module.invalidate(["branding"], confirmed);
  assert.equal(calls.filter(call => call === "branding").length, 1);
  assert.strictEqual(await module.readBranding(), confirmed);
  assert.strictEqual(module.snapshot().data.branding, confirmed);
  await module.invalidate(["branding"]);
  assert.equal(calls.filter(call => call === "branding").length, 2);
});

test("loading state belongs to one console lifetime", async () => {
  const a = createConsoleReadModule(memoryPort([])), b = createConsoleReadModule(memoryPort([]));
  const pending = deferred<string>();
  const resource = a.resource(() => pending.promise, ["users"]);
  const close = resource.subscribe(() => {});
  assert.deepEqual(b.snapshot().loading, []);
  close();
  assert.deepEqual(a.snapshot().loading, []);
  pending.resolve("ignored");
  await Promise.resolve();
});
