// C8：页面依赖集合的纯 seam。错误逐集合保留，重试计划一次覆盖全部声明。

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ALL_COLLECTIONS, collectionLabel, declaredErrors, initialRetryState, loadPlan, retryReducer,
  type RetryState,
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

test("声明 N 个集合就产生 N 个重试目标，且只递增一次 attempt", () => {
  for (let n = 1; n <= ALL_COLLECTIONS.length; n++) {
    const declared = ALL_COLLECTIONS.slice(0, n) as LoadedCollection[];
    let state: RetryState = initialRetryState;
    state = retryReducer(state, { kind: "retry", collections: declared });
    assert.equal(state.attempt, 1, `declared=${n}`);
    assert.deepEqual(loadPlan(state), declared, `declared=${n}`);
    assert.equal(loadPlan(state).length, n, `declared=${n}`);
  }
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

  let state: RetryState = initialRetryState;
  state = retryReducer(state, { kind: "retry", collections: ["policies", "abac", "orgMfa"] });
  assert.equal(state.attempt, 1);
  assert.deepEqual(loadPlan(state), ["policies", "abac", "orgMfa"]);
});

test("旧式逐个声明也合并，不再被最后一个覆盖", () => {
  let state: RetryState = initialRetryState;
  state = retryReducer(state, { kind: "retry", collections: ["roles"] });
  state = retryReducer(state, { kind: "retry", collections: ["permissions"] });
  assert.equal(state.attempt, 2);
  assert.deepEqual(loadPlan(state), ["roles", "permissions"]);

  // 一次 retryCollections 是同样效果，但只 bump 一次。
  const once = retryReducer(initialRetryState, { kind: "retry", collections: ["roles", "permissions"] });
  assert.equal(once.attempt, 1);
  assert.deepEqual(loadPlan(once), ["roles", "permissions"]);
});

test("加载消费计划后清空目标，写失效走全量", () => {
  let state = retryReducer(initialRetryState, { kind: "retry", collections: ["roles", "permissions"] });
  state = retryReducer(state, { kind: "load" });
  assert.deepEqual(state.targets, []);
  assert.deepEqual(loadPlan(state), ALL_COLLECTIONS);

  state = retryReducer(state, { kind: "retry", collections: ["orgs"] });
  state = retryReducer(state, { kind: "invalidate" });
  assert.equal(state.attempt, 3);
  assert.deepEqual(loadPlan(state), ALL_COLLECTIONS, "写路径失效必须重载全部集合");
});
