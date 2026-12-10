import assert from "node:assert/strict";
import { test } from "node:test";
import { createAppBrandingEditor, HEADLINE_MAX } from "./app-branding-editor.ts";
import { t } from "./i18n/index.ts";

const editor = createAppBrandingEditor();

test("normalize/update 只保留可覆盖字段", () => {
  const view = {
    overlay: {
      productName: "Acme CRM",
      // 后端视图里即使出现租户事实，也不能进入编辑状态。
      organizationName: "Tenant Org",
      login: { copy: { "zh-CN": { headline: "登录" } }, showRegister: false },
    } as never,
    draftVersion: 1,
    publishedAt: "",
    resolved: {} as never,
  };
  const draft = editor.normalize(view);
  assert.deepEqual(draft, {
    productName: "Acme CRM",
    login: { copy: { "zh-CN": { headline: "登录" } } },
  });
  const next = editor.update(draft, {
    productName: "Renamed",
    tenantId: "other",
    login: { copy: { en: { desc: "" } }, showRegister: true },
  } as never);
  assert.deepEqual(next, {
    productName: "Renamed",
    login: { copy: { en: { desc: "" } } },
  });
});

test("dirty 忽略键序但识别内容变化；空串保留给服务端归一化", () => {
  const a = { login: { copy: { en: { headline: "one" }, zh: { headline: "two" } } } };
  const b = { login: { copy: { zh: { headline: "two" }, en: { headline: "one" } } } };
  assert.equal(editor.dirty(a, b), false);
  assert.equal(editor.dirty(a, editor.setCopy(a, "en", { headline: "changed" })), true);
  const empty = editor.update({}, { productName: "" });
  assert.equal(empty.productName, "");
  assert.deepEqual(editor.overlayOf(empty), { productName: "" });
});

test("validate 复用长度、颜色与 URL 规则", () => {
  assert.equal(editor.validate({ primaryColor: "red" }), t("branding.error.primaryColor"));
  assert.equal(editor.validate({ logoUrl: "data:image/png;base64,AAA" }), t("branding.error.logoUrl"));
  assert.equal(editor.validate({
    login: { copy: { "zh-CN": { headline: "x".repeat(HEADLINE_MAX + 1) } } },
  }), t("branding.error.headlineTooLong"));
  assert.equal(editor.validate({ productName: "Acme" }), null);
});

test("copyLocales 合并租户语言与已有标语语言", () => {
  const draft = editor.setCopy({}, "fr", { headline: "Bonjour" });
  assert.deepEqual(editor.copyLocales(draft, ["zh-CN", "en"]), ["zh-CN", "en", "fr"]);
});
