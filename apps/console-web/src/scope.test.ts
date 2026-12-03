import assert from "node:assert/strict";
import { test } from "node:test";
import { fixtureData } from "./test-fixtures/data.ts";
import {
  inScope, organizationScope, roleScope, scopeFromSelection, scopeLabel,
  selectionValue, tenantScope, toBackendScope,
} from "./scope.ts";

test("role scope comes from bindings, never from a display label", () => {
  const orgs = fixtureData().orgs;
  const bindings = [{ id: "b1", userId: "u1", userName: "u", org: { id: "o3", name: "应用组" }, inherit: true, createdAt: "" }];
  const scope = roleScope("organization", bindings);
  assert.deepEqual(scope, organizationScope("o3"));
  assert.equal(scopeLabel(scope, orgs), "应用组");
  assert.equal(toBackendScope(scope), "organization");
  assert.equal(inScope(scope, "o3"), true);
  assert.equal(inScope(scope, "o1"), false);
  assert.equal(inScope(tenantScope, "o1"), false);
  assert.equal(inScope(tenantScope, null), true);
});

test("selection carries an org id, not an org name", () => {
  assert.deepEqual(scopeFromSelection("tenant"), tenantScope);
  assert.deepEqual(scopeFromSelection("organization"), organizationScope());
  assert.equal(selectionValue(organizationScope("o1")), "o1");
  assert.equal(selectionValue(organizationScope()), "organization");
  assert.equal(scopeLabel(tenantScope, fixtureData().orgs), "租户级");
});

test("an org-scoped role without bindings has no invented org", () => {
  const scope = roleScope("organization", []);
  assert.deepEqual(scope, organizationScope());
  assert.equal(scopeLabel(scope, fixtureData().orgs), "组织级");
  assert.equal(inScope(scope, "o1"), false);
});
