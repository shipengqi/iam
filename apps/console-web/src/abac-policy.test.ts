import assert from "node:assert/strict";
import { test } from "node:test";
import { abacDraftOf, abacInputOf, validateABACDraft } from "./abac-policy.ts";
import type { ABACPolicy } from "./data.ts";

const policy: ABACPolicy = {
  id: "abac-1", name: "Owner", effect: "allow", resource: "/orders/*", action: "get",
  conditions: { attr: "resource.owner_id", op: "eq", value: "${user.id}" },
  priority: 10, enabled: true,
};

test("ABAC draft 完整往返，写负载不加客户端类型或 secret", () => {
  const draft = abacDraftOf(policy);
  assert.equal(validateABACDraft(draft), null);
  assert.deepEqual(abacInputOf(draft), {
    name: "Owner", effect: "allow", resource: "/orders/*", action: "get",
    conditions: policy.conditions, priority: 10, enabled: true,
  });
  assert.deepEqual(abacDraftOf().conditionsText, "{}");
});

test("空条件是合法的全量生效策略，非法 JSON/基础字段被拒绝", () => {
  const empty = { ...abacDraftOf(policy), conditionsText: "{}" };
  assert.equal(validateABACDraft(empty), null);
  assert.deepEqual(abacInputOf(empty).conditions, {});

  assert.match(validateABACDraft({ ...empty, name: "  " }) ?? "", /名称/);
  assert.match(validateABACDraft({ ...empty, resource: "" }) ?? "", /资源/);
  assert.match(validateABACDraft({ ...empty, priority: "x" }) ?? "", /整数/);
  assert.match(validateABACDraft({ ...empty, conditionsText: "[]" }) ?? "", /对象/);
  assert.match(validateABACDraft({ ...empty, conditionsText: "{" }) ?? "", /JSON/);
});
