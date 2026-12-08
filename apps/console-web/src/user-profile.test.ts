import assert from "node:assert/strict";
import { test } from "node:test";
import type { User } from "./data.ts";
import {
  draftFromUser, hasEmailChanges, hasOrgChanges, hasPhoneChanges, hasProfileChanges,
  profilePatch, validateEmail, validatePhone, validateProfileDraft,
} from "./user-profile.ts";

const user: User = {
  id: "u1", name: "张三", username: "zhangsan", status: "active",
  orgIds: ["o1", "o2"], phone: "13800000000", email: "zhangsan@example.com",
  avatarUrl: "https://example.com/a.png", lastLogin: null, mfa: null, sessions: null, roles: [],
};

test("draftFromUser 保留组织顺序并镜像头像字段", () => {
  const draft = draftFromUser(user);
  assert.deepEqual(draft.orgIds, ["o1", "o2"]);
  assert.equal(draft.avatarUrl, "https://example.com/a.png");
  draft.orgIds.push("o3");
  assert.deepEqual(user.orgIds, ["o1", "o2"], "草稿不能反向修改只读用户");
});

test("profilePatch 只提交变化字段，并支持清空头像", () => {
  const base = draftFromUser(user);
  const same = draftFromUser(user);
  assert.deepEqual(profilePatch(base, same), {});

  const renamed = { ...base, name: "李四" };
  assert.deepEqual(profilePatch(base, renamed), { displayName: "李四" });

  const cleared = { ...base, avatarUrl: "" };
  assert.deepEqual(profilePatch(base, cleared), { avatarUrl: "" });
});

test("分块变更检测互不串扰", () => {
  const base = draftFromUser(user);
  assert.equal(hasProfileChanges(base, { ...base, phone: "13900000000" }), false);
  assert.equal(hasPhoneChanges(base, { ...base, phone: "13900000000" }), true);
  assert.equal(hasEmailChanges(base, { ...base, email: "new@example.com" }), true);
  assert.equal(hasOrgChanges(base, { ...base, orgIds: ["o2", "o1"] }), true);
  assert.equal(hasOrgChanges(base, { ...base, orgIds: ["o1", "o2"] }), false);
});

test("客户端校验拒绝空姓名、非法手机与邮箱", () => {
  const base = draftFromUser(user);
  assert.ok(validateProfileDraft({ ...base, name: "   " }));
  assert.equal(validateProfileDraft(base), null);
  assert.ok(validatePhone("123"));
  assert.ok(validatePhone(""));
  assert.equal(validatePhone("+8613800000000"), null);
  assert.ok(validateEmail("not-an-email"));
  assert.equal(validateEmail("new@example.com"), null);
});
