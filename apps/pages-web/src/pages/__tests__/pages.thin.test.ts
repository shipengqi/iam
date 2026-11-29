// 源码级守卫：六页必须退成薄 adapter，不得自持提交状态机。
// 运行：pnpm --filter @iam/pages-web test

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const PAGES = ["Login", "ForgotPassword", "ResetPassword", "Mfa", "Register", "Passkey"] as const;

function sourceOf(page: string): string {
  const path = new URL(`../${page}.tsx`, import.meta.url);
  return readFileSync(path, "utf8");
}

test("TestPagesDoNotOwnSubmitStateMachines", () => {
  for (const page of PAGES) {
    const source = sourceOf(page);
    assert.ok(source.includes("useAuth"), `${page} 必须通过 useAuth 跨 seam`);
    assert.ok(source.includes("submit({"), `${page} 只声明领域意图`);
    for (const forbidden of ["authorizeURL", "window.location.assign", "catch (", "const [busy,", "const [error,"]) {
      assert.ok(!source.includes(forbidden), `${page} 不得包含提交状态机片段: ${forbidden}`);
    }
  }
});

test("TestNeedsMfaBranchLivesInModule", () => {
  const path = new URL("../../../../../packages/sdk-react/src/auth-transaction.ts", import.meta.url);
  const core = readFileSync(path, "utf8");
  assert.ok(core.includes('effects.navigate("mfa")'), "needs_mfa 必须留在 module 内并自动导航");
  assert.ok(core.includes('status: "mfa-required"'), "mfa-required 三态分支不得删除");
  assert.ok(core.includes("state.challenge?.token"), "mfa 提交必须从 module 持有的 challenge 取 token");
});
