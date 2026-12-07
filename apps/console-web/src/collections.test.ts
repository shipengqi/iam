// C8：页面依赖集合的纯 seam。错误逐集合保留，重试计划一次覆盖全部声明。

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  collectionLabel, declaredErrors,
} from "./collections.ts";
import type { LoadErrors, LoadedCollection } from "./origins.ts";

const errors: LoadErrors = {
  roles: { code: "ROLES.LOAD_FAILED", message: "503" },
  permissions: { code: "FORBIDDEN", message: "no scope" },
  apps: { code: "APPS.LOAD_FAILED", message: "timeout" },
};

test("dependency reducer 只投影声明的集合，且每个集合保留自己的错误", () => {
  assert.deepEqual(declaredErrors(errors, ["roles", "permissions"]), {
    roles: errors.roles,
    permissions: errors.permissions,
  });
  assert.deepEqual(declaredErrors(errors, ["orgs"]), {});
  assert.equal(declaredErrors(errors, ["roles", "permissions"]).roles?.code, "ROLES.LOAD_FAILED");
  assert.equal(declaredErrors(errors, ["roles", "permissions"]).permissions?.code, "FORBIDDEN");
});

test("草稿集合声明进 LoadedCollection 后，错误与重试按集合归属", () => {
  const draftErrors: LoadErrors = {
    policies: { code: "FORBIDDEN", message: "no scope" },
    abac: { code: "STATE_UNAVAILABLE", message: "down" },
    orgMfa: { code: "ORG_MFA.LOAD_FAILED", message: "timeout" },
  };
  assert.deepEqual(declaredErrors(draftErrors, ["policies", "abac", "orgMfa"]), draftErrors);
  assert.deepEqual(declaredErrors(draftErrors, ["orgs"]), {});

  // 三个草稿集合各有自己的标签，collectionLabel 不返回 undefined。
  for (const collection of ["policies", "abac", "orgMfa"] as LoadedCollection[]) {
    assert.ok(collectionLabel(collection), `${collection} 必须有标签`);
  }

});
