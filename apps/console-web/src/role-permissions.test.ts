import assert from "node:assert/strict";
import { test } from "node:test";
import { IAMError } from "./console-error.ts";
import { planRolePermissions, setRolePermissions, type RolePermissionsDeps } from "./role-permissions.ts";
import type { PartialWrite } from "./write-ports.ts";

function harness(current: string[], target: string[], failOn?: { operation: "grant" | "revoke"; code: string }): RolePermissionsDeps & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    roleID: "r1",
    current,
    target,
    resolveID: (code) => ({ a: "id-a", b: "id-b", c: "id-c" })[code],
    async grant(_roleID, permissionID) {
      calls.push(`grant:${permissionID}`);
      if (failOn?.operation === "grant" && permissionID === failOn.code) throw new IAMError("nope", "FORBIDDEN");
    },
    async revoke(_roleID, permissionID) {
      calls.push(`revoke:${permissionID}`);
      if (failOn?.operation === "revoke" && permissionID === failOn.code) throw new IAMError("nope", "FORBIDDEN");
    },
  };
}

test("planRolePermissions 只产出差集并按稳定顺序排序", () => {
  assert.deepEqual(planRolePermissions(["a", "b"], ["b", "c", "a"]), { grants: ["c"], revokes: [] });
  assert.deepEqual(planRolePermissions(["c", "a", "b"], ["b"]), { grants: [], revokes: ["a", "c"] });
  assert.deepEqual(planRolePermissions(["a", "a"], ["a", "a"]), { grants: [], revokes: [] });
});

test("一次保存先授予后撤销，每个权限只提交一次", async () => {
  const deps = harness(["a", "c"], ["a", "b"]);
  const result = await setRolePermissions(deps);
  assert.deepEqual(result, ["a", "b"]);
  assert.deepEqual(deps.calls, ["grant:id-b", "revoke:id-c"]);
});

test("部分失败返回已提交/未提交与原因，不继续后续操作", async () => {
  const result = await setRolePermissions(harness(["c"], ["a", "b", "d"], { operation: "grant", code: "id-b" }));
  assert.ok(result && typeof result === "object" && "partial" in result);
  const partial = result as PartialWrite & { appliedKinds: { grants: string[] }; pendingKinds: { grants: string[]; revokes: string[] } };
  assert.deepEqual(partial.appliedKinds.grants, ["a"]);
  assert.deepEqual(partial.pendingKinds, { grants: ["b", "d"], revokes: ["c"] });
  assert.deepEqual(partial.failed, { operation: "grant", code: "FORBIDDEN" });
  assert.ok(partial.applied.includes("grant:a"));
  assert.ok(partial.pending.includes("revoke:c"));
});

test("撤销失败不掩盖此前已授予的结果", async () => {
  const result = await setRolePermissions(harness(["a", "b"], [], { operation: "revoke", code: "id-b" }));
  const partial = result as PartialWrite;
  assert.deepEqual(partial.applied, ["revoke:a"]);
  assert.deepEqual(partial.pending, ["revoke:b"]);
  assert.equal(partial.failed.operation, "revoke");
});

test("用重载后的权威基准重试只提交剩余动作", async () => {
  const first = harness([], ["a", "b"], { operation: "grant", code: "id-a" });
  await setRolePermissions(first);
  const retry = harness(["b"], ["a", "b"]);
  const result = await setRolePermissions(retry);
  assert.deepEqual(result, ["a", "b"]);
  assert.deepEqual(retry.calls, ["grant:id-a"]);
});
