// 密码策略深模块的接口级测试：调用方只看到 loadPassword / savePassword，
// wire 映射、全量配置保留、区间校验与失败后的基准都在模块内。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createTenantPolicyModule } from "./tenant-policy.ts";
import { tenantConfigFixture } from "./test-fixtures/data.ts";
import type { TenantConfig } from "./tenant-config.ts";
import type { PasswordPolicyDraft } from "./tenant-config.ts";

async function expectRejection(run: () => Promise<unknown>, expected: RegExp): Promise<void> {
  let rejected: unknown;
  try {
    await run();
  } catch (error) {
    rejected = error;
  }
  assert.ok(rejected, "expected rejection");
  const message = rejected instanceof Error ? rejected.message : String(rejected);
  assert.ok(expected.test(message), `unexpected rejection: ${message}`);
}

test("loadPassword 投影 wire 配置；savePassword 只改 password 并全量回传", async () => {
  const original = tenantConfigFixture();
  const saved: TenantConfig[] = [];
  const returned: TenantConfig = {
    ...original,
    password: { ...original.password, min_length: 10, require_symbol: false },
  };
  const editor = createTenantPolicyModule({
    load: async () => original,
    save: async (config) => {
      saved.push(config);
      return returned;
    },
  });

  const draft = await editor.loadPassword();
  assert.deepEqual(draft, {
    minLength: 8, maxLength: 128,
    requireUpper: true, requireLower: true, requireDigit: true,
    requireSymbol: true, checkLeaked: true,
  });

  draft.minLength = 10;
  draft.requireSymbol = false;
  const confirmed = await editor.savePassword(draft);

  assert.equal(saved.length, 1);
  assert.deepEqual(saved[0].auth, original.auth);
  assert.deepEqual(saved[0].login, original.login);
  assert.deepEqual(saved[0].password, returned.password);
  assert.deepEqual(confirmed, {
    minLength: 10, maxLength: 128,
    requireUpper: true, requireLower: true, requireDigit: true,
    requireSymbol: false, checkLeaked: true,
  });
});

test("非法草稿在写请求之前被拒绝", async () => {
  const original = tenantConfigFixture();
  let saveCalls = 0;
  const editor = createTenantPolicyModule({
    load: async () => original,
    save: async () => { saveCalls++; return original; },
  });
  const base = await editor.loadPassword();
  const drafts: Array<[Partial<PasswordPolicyDraft>, RegExp]> = [
    [{ minLength: 3 }, /最小长度/],
    [{ minLength: 1.5 }, /最小长度/],
    [{ maxLength: 257 }, /最大长度需为/],
    [{ minLength: 20, maxLength: 10 }, /不能小于最小长度/],
  ];
  for (const [patch, expected] of drafts) {
    await expectRejection(() => editor.savePassword({ ...base, ...patch }), expected);
  }
  assert.equal(saveCalls, 0);
});

test("保存失败不替换加载基准，重试仍基于服务端原始配置", async () => {
  const original = tenantConfigFixture();
  const submitted: TenantConfig[] = [];
  let attempts = 0;
  const editor = createTenantPolicyModule({
    load: async () => original,
    save: async (config) => {
      submitted.push(config);
      attempts++;
      if (attempts === 1) throw new Error("注入失败");
      return { ...config, password: { ...config.password, min_length: 12 } };
    },
  });

  const draft = await editor.loadPassword();
  draft.minLength = 12;
  await expectRejection(() => editor.savePassword(draft), /注入失败/);
  const confirmed = await editor.savePassword(draft);

  assert.equal(confirmed.minLength, 12);
  assert.equal(submitted.length, 2);
  assert.deepEqual(submitted[0].auth, original.auth);
  assert.deepEqual(submitted[1].login, original.login);
});
