import assert from "node:assert/strict";
import { test } from "node:test";
import { INTENTS } from "./admin-contract.generated.ts";
import { INVALIDATED_COLLECTIONS, invalidatedCollections } from "./write-invalidation.ts";
import type { WriteIntent } from "./write-ports.ts";

test("every declared write intent has an explicit invalidation scope", () => {
  assert.deepEqual(Object.keys(INVALIDATED_COLLECTIONS).sort(), Object.keys(INTENTS).sort());
  for (const intent of Object.keys(INTENTS) as WriteIntent[]) {
    const collections = invalidatedCollections(intent);
    assert.ok(Array.isArray(collections), `${intent} must declare collections`);
    assert.equal(new Set(collections).size, collections.length, `${intent} must not duplicate collections`);
  }
});

test("invalidation scopes never fan out to unrelated collections", () => {
  assert.deepEqual(invalidatedCollections("ORG_CREATE"), ["orgs"]);
  assert.deepEqual(invalidatedCollections("USER_CREATE"), ["users"]);
  assert.deepEqual(invalidatedCollections("ROLE_PERMISSIONS_SET"), ["roles"]);
  assert.deepEqual(invalidatedCollections("PERMISSION_DELETE"), ["permissions", "roles"]);
  assert.deepEqual(invalidatedCollections("APP_CREATE"), ["apps"]);
  assert.ok(!invalidatedCollections("APP_CREATE").includes("roles"));
  assert.ok(!invalidatedCollections("USER_CREATE").includes("permissions"));
});
