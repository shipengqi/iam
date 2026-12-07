// 控制台读取深模块的契约：依赖顺序、部分失败、角色权限错误与定向重试。

import assert from "node:assert/strict";
import { test } from "node:test";
import { IAMError } from "./console-error.ts";
import { createConsoleReadModule, type ConsoleReadPort } from "./console-read.ts";
import { fixtureData } from "./test-fixtures/data.ts";
import { emptyData, emptyOrigins } from "./data.ts";
import { ALL_COLLECTIONS } from "./collections.ts";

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
    async loadBindings() { calls.push("bindings"); return snapshot.roles.flatMap((role) => role.bindings); },
    async loadRoles() { calls.push("roles"); return snapshot.roles; },
    ...overrides,
  };
}

test("a first failed load leaves the console empty instead of displaying sample entities", async () => {
  const snapshot = emptyData("t1");
  const port = memoryPort([], {
    async loadUsers() { throw new IAMError("服务不可用", "STATE_UNAVAILABLE"); },
    async loadOrgs() { throw new IAMError("服务不可用", "STATE_UNAVAILABLE"); },
  });
  const result = await createConsoleReadModule(port).load({
    plan: ["users", "orgs", "roles"], snapshot, origins: emptyOrigins(), tenantKey: "t1",
  });
  const data = { ...snapshot, ...result.data };
  assert.deepEqual(data.users, []);
  assert.deepEqual(data.orgs, []);
  assert.deepEqual(data.roles, []);
  assert.equal(result.origins.users, "unavailable");
  assert.equal(result.errors.users?.code, "STATE_UNAVAILABLE");
});

test("overview is a standalone summary and is never synthesized into audit events", async () => {
  const port = memoryPort([], {
    async loadOverview() {
      return { users: 5, active: 1, mfa: 1, passkey: 0, auditTotal: 2,
        auditSuccess: 1, auditFailure: 1,
        trends: [{ date: "2026-12-02", events: 1 }, { date: "2026-12-03", events: 1 }],
        topActions: [] };
    },
  });
  const result = await createConsoleReadModule(port).load({
    plan: ["audit"], snapshot: fixtureData(), origins: emptyOrigins(), tenantKey: "t1",
  });
  assert.deepEqual(result.data.audit, [], "trends must not become events with fake actor/IP");
  assert.equal(result.data.overview?.auditTotal, 2);
  assert.equal(result.data.overview?.trends.length, 2);
  assert.equal(result.origins.audit, "live");
});

test("base reads run before the role join and every collection is published together", async () => {
  const calls: string[] = [];
  const result = await createConsoleReadModule(memoryPort(calls)).load({
    plan: ALL_COLLECTIONS, snapshot: fixtureData(), origins: emptyOrigins(), tenantKey: "t1",
  });
  const bindingIndex = calls.indexOf("bindings");
  assert.ok(bindingIndex >= 0, "bindings must be loaded");
  for (const collection of ["users", "orgs", "permissions"]) {
    assert.ok(calls.indexOf(collection) < bindingIndex, `${collection} must be read before the role join`);
  }
  assert.ok(calls.indexOf("roles") > bindingIndex, "roles must be projected after bindings");
  assert.equal(result.data.roles?.length, fixtureData().roles.length);
  assert.equal(result.origins.roles, "live");
  assert.deepEqual(result.errors, {});
  assert.equal(result.data.tenant?.key, "t1");
});

test("a failed role-permission read is visible and never marked live", async () => {
  const calls: string[] = [];
  const port = memoryPort(calls, {
    async loadRoles() {
      calls.push("roles");
      throw new IAMError("角色权限读取失败", "ROLE_PERMISSIONS.LOAD_FAILED");
    },
  });
  const result = await createConsoleReadModule(port).load({
    plan: ["roles"], snapshot: fixtureData(), origins: emptyOrigins(), tenantKey: "t1",
  });
  assert.equal(result.errors.roles?.code, "ROLE_PERMISSIONS.LOAD_FAILED");
  assert.equal(result.origins.roles, "unavailable");
  assert.equal(result.data.roles, undefined, "previous role data must be retained");
  assert.deepEqual(calls, ["bindings", "roles"]);
});

test("a failed role dependency does not feed stale sample data into the join", async () => {
  const calls: string[] = [];
  const port = memoryPort(calls, {
    async loadUsers() { calls.push("users"); throw new IAMError("用户读取失败", "USERS.LOAD_FAILED"); },
  });
  const result = await createConsoleReadModule(port).load({
    plan: ALL_COLLECTIONS, snapshot: fixtureData(), origins: emptyOrigins(), tenantKey: "t1",
  });
  assert.equal(result.errors.users?.code, "USERS.LOAD_FAILED");
  assert.ok(result.errors.roles, "roles must report its failed dependency");
  assert.ok(!calls.includes("bindings"), "no join may run with an unproven dependency");
  assert.equal(result.origins.roles, "unavailable");
  assert.equal(result.origins.orgs, "live", "successful collections stay live");
  assert.ok(result.data.orgs, "successful data is still published");
});

test("retrying only roles skips base reads and keeps other origins", async () => {
  const calls: string[] = [];
  const origins = { ...emptyOrigins(), orgs: "live" as const, users: "live" as const };
  const result = await createConsoleReadModule(memoryPort(calls)).load({
    plan: ["roles"], snapshot: fixtureData(), origins, tenantKey: "t1",
  });
  assert.deepEqual(calls, ["bindings", "roles"]);
  assert.equal(result.origins.orgs, "live");
  assert.equal(result.origins.roles, "live");
  assert.deepEqual(result.errors, {});
});
