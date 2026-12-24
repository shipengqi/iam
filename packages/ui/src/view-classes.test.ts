// 类名不再是跨包 interface：本包声明与样式表必须双向一一对应。
// 任一处改名都会在这里失败，调用方只经 card-view 的语义原语消费样式。
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { VIEW_CLASS } from "./view-classes.ts";

const css = readFileSync(new URL("./branding-view.css", import.meta.url), "utf8");

function declaredClasses(stylesheet: string): Set<string> {
  return new Set([...stylesheet.matchAll(/\.([A-Za-z][\w-]*)/g)].map((match) => match[1]));
}

test("TestEveryDeclaredClassHasStyle", () => {
  const declared = declaredClasses(css);
  for (const [name, className] of Object.entries(VIEW_CLASS)) {
    assert.ok(declared.has(className), `${name} 的 ${className} 在 branding-view.css 中没有规则`);
  }
});

test("TestEveryStyleClassIsDeclared", () => {
  const expected = new Set<string>(Object.values(VIEW_CLASS));
  for (const className of declaredClasses(css)) {
    assert.ok(expected.has(className), `样式表里的 ${className} 未登记在 VIEW_CLASS`);
  }
});

test("TestViewTokensStayScoped", () => {
  assert.ok(!/(^|\n)\s*:root\s*\{/.test(css), "视图 token 不得挂 :root 污染管理台");
  assert.match(css, /@container\s+iam-view/, "响应式必须用 @container 而不是视口 @media");
});

test("TestMotionRespectsPreviewAndReducedMotion", () => {
  assert.match(css, /\.iam-card\s*\{[^}]*animation:\s*iam-card-in/);
  // 产品名从顶部落下，不能套 overflow:hidden 遮罩；主标题仍用逐行遮罩。
  assert.match(css, /\.iam-brand-name\s*\{[^}]*overflow:\s*visible/);
  assert.match(css, /\.iam-brand-line\s*\{[^}]*overflow:\s*hidden/);
  // 品牌区不保留持续圆环漂浮或轨道动画；圆环回到静态装饰。
  assert.ok(!/iam-ring-[ab]-float/.test(css), "圆环不应保留持续漂浮动画");
  assert.match(css, /\.branding-preview[^{}]*\.iam-card[^{}]*\{[^}]*animation:\s*none/);
  assert.match(css, /\.branding-preview[^{}]*\.iam-tools[^{}]*\{[^}]*animation:\s*none/);
  const reduced = css.match(/@media \(prefers-reduced-motion: reduce\)\s*\{([\s\S]*?)\n\}/)?.[1] ?? "";
  assert.match(reduced, /animation:\s*none\s*!important/);
  assert.match(reduced, /transition:\s*none\s*!important/);
});
