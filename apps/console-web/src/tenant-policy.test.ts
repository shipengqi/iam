// 策略深模块的接口级测试：调用方只看到 load / save，
// wire 映射、全量配置保留、区间校验、模式/布尔归一与失败基准都在模块内。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createTenantPolicyModule } from "./tenant-policy.ts";
import { tenantConfigFixture } from "./test-fixtures/data.ts";
import type { CaptchaMode, PasswordPolicyDraft, TenantConfig } from "./tenant-config.ts";
import type { PolicyDraft } from "./tenant-policy.ts";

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

test("load 投影三段草稿；save 只改 password / captcha_mode / require_mfa 并全量回传", async () => {
  const original = tenantConfigFixture();
  const saved: TenantConfig[] = [];
  const returned: TenantConfig = {
    ...original,
    auth: { ...original.auth, captcha_mode: "behavior", require_mfa: true },
    password: { ...original.password, min_length: 10, require_symbol: false },
  };
  const editor = createTenantPolicyModule({
    load: async () => original,
    save: async (config) => {
      saved.push(config);
      return returned;
    },
  });

  const draft = await editor.load();
  assert.deepEqual(draft, {
    password: {
      minLength: 8, maxLength: 128,
      requireUpper: true, requireLower: true, requireDigit: true,
      requireSymbol: true, checkLeaked: true,
    },
    captchaMode: "image",
    requireMfa: false,
    requireVerifiedEmail: true,
  });

  const next: PolicyDraft = {
    password: { ...draft.password, minLength: 10, requireSymbol: false },
    captchaMode: "behavior",
    requireMfa: true,
    requireVerifiedEmail: true,
  };
  const confirmed = await editor.save(next);

  assert.equal(saved.length, 1);
  assert.deepEqual(saved[0].auth, {
    sso_enabled: true, sso_session_ttl: 43200, allow_register: true, captcha_mode: "behavior", require_mfa: true, require_verified_email: true,
  });
  assert.deepEqual(saved[0].login, original.login);
  assert.deepEqual(saved[0].password, returned.password);
  assert.deepEqual(confirmed, {
    password: {
      minLength: 10, maxLength: 128,
      requireUpper: true, requireLower: true, requireDigit: true,
      requireSymbol: false, checkLeaked: true,
    },
    captchaMode: "behavior",
    requireMfa: true,
    requireVerifiedEmail: true,
  });
});

test("非法草稿在写请求之前被拒绝", async () => {
  const original = tenantConfigFixture();
  let saveCalls = 0;
  const editor = createTenantPolicyModule({
    load: async () => original,
    save: async () => { saveCalls++; return original; },
  });
  const base = await editor.load();
  const passwordDrafts: Array<[Partial<PasswordPolicyDraft>, RegExp]> = [
    [{ minLength: 3 }, /最小长度/],
    [{ minLength: 1.5 }, /最小长度/],
    [{ maxLength: 257 }, /最大长度需为/],
    [{ minLength: 20, maxLength: 10 }, /不能小于最小长度/],
  ];
  for (const [patch, expected] of passwordDrafts) {
    await expectRejection(
      () => editor.save({ ...base, password: { ...base.password, ...patch } }),
      expected,
    );
  }
  await expectRejection(
    () => editor.save({ ...base, captchaMode: "slide" as CaptchaMode }),
    /验证码模式/,
  );
  assert.equal(saveCalls, 0);
});

test("wire 中未知的 captcha_mode 归一为默认模式", async () => {
  const original: TenantConfig = {
    ...tenantConfigFixture(),
    auth: { ...tenantConfigFixture().auth, captcha_mode: "slide" as CaptchaMode },
  };
  const editor = createTenantPolicyModule({
    load: async () => original,
    save: async (config) => config,
  });
  const draft = await editor.load();
  assert.equal(draft.captchaMode, "image");
  const saved = await editor.save(draft);
  assert.equal(saved.captchaMode, "image");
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

  const draft = await editor.load();
  draft.password.minLength = 12;
  draft.captchaMode = "behavior";
  await expectRejection(() => editor.save(draft), /注入失败/);
  const confirmed = await editor.save(draft);

  assert.equal(confirmed.password.minLength, 12);
  assert.equal(confirmed.captchaMode, "behavior");
  assert.equal(submitted.length, 2);
  assert.deepEqual(submitted[0].auth, { ...original.auth, captcha_mode: "behavior", require_mfa: false, require_verified_email: true });
  assert.deepEqual(submitted[1].auth, { ...original.auth, captcha_mode: "behavior", require_mfa: false, require_verified_email: true });
  assert.deepEqual(submitted[1].login, original.login);
});

test("wire 中 require_mfa 缺省或非布尔时归一为关闭，true 时投影为开启", async () => {
  const fixture = tenantConfigFixture();
  for (const value of [undefined, "true", 1]) {
    let submitted: TenantConfig | null = null;
    const editor = createTenantPolicyModule({
      load: async () => ({ ...fixture, auth: { ...fixture.auth, require_mfa: value as unknown as boolean } }),
      save: async (config) => { submitted = config; return config; },
    });
    const draft = await editor.load();
    assert.equal(draft.requireMfa, false, `wire 值 ${String(value)} 应归一为关闭`);
    await editor.save(draft);
    assert.equal((submitted as TenantConfig | null)?.auth.require_mfa, false);
  }

  const enabled = createTenantPolicyModule({
    load: async () => ({ ...fixture, auth: { ...fixture.auth, require_mfa: true } }),
    save: async (config) => config,
  });
  assert.equal((await enabled.load()).requireMfa, true);
});
