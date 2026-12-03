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
  assert.deepEqual(view.login, { showRegister: true, showForgotPassword: true, captcha: "" } as never);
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

test("parseLocales splits both comma styles", () => {
  assert.deepEqual(editor.parseLocales("zh-CN, en-US，fr-FR"), ["zh-CN", "en-US", "fr-FR"]);
});
