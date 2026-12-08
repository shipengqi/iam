// 品牌编辑深模块的契约测试：断言全部通过模块的 interface，不触碰 React 或 HTTP。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createBrandingEditor } from "./branding-editor.ts";
import type { Branding } from "./data.ts";

const editor = createBrandingEditor();
const base: Branding = {
  tenantId: "t1", productName: "Acme", organizationName: "Acme Ltd",
  copyright: "© Acme", primaryColor: "#FFE3D6", draftVersion: 2, publishedAt: "2026-12-01T00:00:00Z",
};

test("normalize fills every wire field and keeps version metadata", () => {
  const view = editor.normalize({ tenantId: "t1", productName: "", organizationName: "", copyright: "", primaryColor: "" } as Branding);
  assert.equal(view.productName, "Workforce ID");
  assert.equal(view.organizationName, "IAM");
  assert.equal(view.primaryColor, "#FFE3D6");
  assert.equal(view.draftVersion, 0);
  assert.equal(view.publishedAt, "");
  assert.deepEqual(view.login, { showRegister: true, showForgotPassword: true } as never);
});

test("update only accepts editable fields", () => {
  const next = editor.update(base, { productName: "New" });
  assert.equal(next.productName, "New");
  assert.equal(next.draftVersion, base.draftVersion);
  const tampered = editor.update(base, { draftVersion: 99 } as never);
  assert.equal(tampered.draftVersion, base.draftVersion);
});

test("validate mirrors server wire constraints", () => {
  assert.equal(editor.validate(base), null);
  assert.ok(/产品名称/.test(editor.validate({ ...base, productName: "  " }) ?? ""));
  assert.ok(/RRGGBB/.test(editor.validate({ ...base, primaryColor: "red" }) ?? ""));
  assert.ok(/https/.test(editor.validate({ ...base, logoUrl: "javascript:alert(1)" }) ?? ""));
  assert.ok(/https/.test(editor.validate({ ...base, faviconUrl: "//evil.example/x" }) ?? ""));
  assert.equal(editor.validate({ ...base, logoUrl: "/logo.svg" }), null);
});

test("dirty ignores version metadata and compares only editable fields", () => {
  assert.equal(editor.dirty(base, base), false);
  assert.equal(editor.dirty({ ...base, draftVersion: 3, publishedAt: "now" }, base), false);
  assert.equal(editor.dirty(editor.update(base, { copyright: "© New" }), base), true);
  assert.equal(editor.dirty(editor.update(base, { locale: ["zh-CN"] }), base), true);
});

test("支持语言与主语言是同一份 wire 数组的两种视图", () => {
  assert.deepEqual(editor.supportedLocales(base), ["zh-CN"]);
  assert.deepEqual(editor.supportedLocales({ ...base, locale: ["en-GB", "zh-CN", "en-US"] }), ["en-US", "zh-CN"]);
  assert.equal(editor.primaryLocale({ ...base, locale: ["zh-CN", "en-US"] }), "zh-CN");
});

test("setSupported / setPrimary 保序且至少保留一种语言", () => {
  const both = editor.setSupported(base, ["zh-CN", "en-US"]);
  assert.deepEqual(both.locale, ["zh-CN", "en-US"]);
  const enFirst = editor.setPrimary(both, "en-US");
  assert.deepEqual(enFirst.locale, ["en-US", "zh-CN"]);
  const onlyEn = editor.setSupported(enFirst, ["en-US"]);
  assert.deepEqual(onlyEn.locale, ["en-US"]);
  assert.deepEqual(editor.setSupported(onlyEn, []), onlyEn, "至少保留一种语言");
  assert.deepEqual(editor.setPrimary(onlyEn, "zh-CN"), onlyEn, "不能把未勾选的语言设为主语言");
  assert.equal(base.locale, undefined, "不就地修改入参");
});

test("normalize 只保留平台支持的语言标签", () => {
  const view = editor.normalize({ ...base, locale: ["ja-JP", " en-US "] });
  assert.deepEqual(view.locale, ["en-US"]);
});

test("copyLocales 合并已声明与已配置的语言，都没有时给一组默认", () => {
  assert.deepEqual(editor.copyLocales(base), ["zh-CN"]);
  assert.deepEqual(editor.copyLocales({ ...base, locale: ["en-US", "zh-CN"] }), ["en-US", "zh-CN"]);
  assert.deepEqual(
    editor.copyLocales({ ...base, locale: ["zh-CN"], login: { copy: { "ja-JP": { headline: "ようこそ" } } } }),
    ["zh-CN", "ja-JP"],
    "已配置但不在语言列表里的标语不能从表单消失",
  );
});

test("setCopy 只改目标语言，其余标语与字段保持不变", () => {
  const withCopy = editor.setCopy(base, "zh-CN", { headline: "欢迎回到\n你的工作空间" });
  const next = editor.setCopy(withCopy, "zh-CN", { desc: "一次登录。" });
  assert.deepEqual(next.login?.copy?.["zh-CN"], { headline: "欢迎回到\n你的工作空间", desc: "一次登录。" });
  assert.equal(base.login, undefined, "不就地修改入参");
  assert.equal(next.productName, base.productName);
});

test("validate 覆盖标语长度与语言键", () => {
  const long = { headline: "长".repeat(61) };
  assert.ok(/60/.test(editor.validate({ ...base, login: { copy: { "zh-CN": long } } }) ?? ""));
  assert.ok(/120/.test(editor.validate({ ...base, login: { copy: { "zh-CN": { desc: "长".repeat(121) } } } }) ?? ""));
  assert.ok(/不能为空/.test(editor.validate({ ...base, login: { copy: { " ": { headline: "x" } } } }) ?? ""));
  assert.equal(editor.validate({ ...base, login: { copy: { "zh-CN": { headline: "欢迎回到" } } } }), null);
});

test("dirty 不受标语表键序影响", () => {
  const zh = { headline: "欢迎回到" };
  const en = { headline: "Welcome back" };
  const one: Branding = { ...base, login: { copy: { "zh-CN": zh, "en-US": en } } };
  const two: Branding = { ...base, login: { copy: { "en-US": en, "zh-CN": zh } } };
  assert.equal(editor.dirty(one, two), false);
  assert.equal(editor.dirty(editor.setCopy(one, "en-US", { headline: "Hi" }), one), true);
});
