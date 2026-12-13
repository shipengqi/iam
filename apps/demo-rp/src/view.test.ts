// 渲染层的回归点只有一个：外部输入（error_description、userinfo 的 sub/email、/config.json
// 的值）进页面时必须被转义。这里直接对产出的标记做断言，不引入 DOM 实现——标记本身就是
// 浏览器要解析的那份字符串，能看住「有没有一个能执行的标签」。

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  errorMarkup, escapeHtml, html, signedInMarkup, signedOutMarkup,
} from "./view.ts";

const HOSTILE = `"><img src=x onerror=alert(document.cookie)>`;

/** 标记里不该出现任何来自外部输入的开标签（属性名留在转义后的文本里是安全的）。 */
function assertInert(markup: string, label: string): void {
  for (const fragment of ["<img", "<script", "<svg", "<iframe"]) {
    assert.ok(!markup.includes(fragment), `${label} 不得出现 ${fragment}`);
  }
}

test("escapeHtml 覆盖五个 HTML 元字符，普通文本原样返回", () => {
  assert.equal(escapeHtml(`&<>"'`), "&amp;&lt;&gt;&quot;&#39;");
  assert.equal(escapeHtml("张三 / admin@example.com"), "张三 / admin@example.com");
  assert.equal(escapeHtml("tenant-t1"), "tenant-t1");
});

test("escapeHtml 对空值给出空串，不产出 \"null\"/\"undefined\"", () => {
  assert.equal(escapeHtml(null), "");
  assert.equal(escapeHtml(undefined), "");
  assert.equal(escapeHtml(0), "0");
});

test("html 模板转义每个插值，静态骨架保持原样", () => {
  const markup = html`<p data-x="${HOSTILE}">${HOSTILE}</p>`;
  assertInert(markup, "模板插值");
  assert.equal(markup.match(/&quot;&gt;&lt;img/g)?.length, 2, "属性值与文本节点都应转义");
  assert.ok(markup.startsWith(`<p data-x="`), "静态骨架不应被改写");
  assert.ok(markup.endsWith("</p>"), "静态骨架不应被改写");
});

test("errorMarkup：错误描述里的标签被转义，失败态与重试按钮仍在", () => {
  const markup = errorMarkup(HOSTILE);
  assertInert(markup, "错误态");
  assert.ok(markup.includes(`data-testid="error"`));
  assert.ok(markup.includes(`data-testid="retry"`));
  assert.ok(markup.includes("&lt;img"));
});

test("errorMarkup：尖括号闭合尝试无法提前结束段落", () => {
  const markup = errorMarkup(`</p><script>alert(1)</script>`);
  assertInert(markup, "闭合尝试");
  assert.equal(markup.split("</p>").length - 1, 1, "只应剩标记自带的那一个段落闭合");
  assert.ok(markup.includes("&lt;/p&gt;"), "注入的闭合标签应被转义成文本");
});

test("signedInMarkup：subject 与租户/客户端标识都被转义，登录态结构不变", () => {
  const markup = signedInMarkup({ subject: HOSTILE, tenantID: HOSTILE, clientID: HOSTILE });
  assertInert(markup, "登录态");
  assert.ok(markup.includes(`data-testid="signed-in"`));
  assert.ok(markup.includes(`data-testid="subject"`));
  assert.ok(markup.includes(`data-testid="sign-out"`));
  assert.ok(markup.includes("&lt;img"));
});

test("signedInMarkup：正常 subject 原样显示（转义不破坏可读性）", () => {
  const markup = signedInMarkup({ subject: "admin@example.com", tenantID: "t1", clientID: "demo-rp" });
  assert.ok(markup.includes(`<code data-testid="subject">admin@example.com</code>`));
  assert.ok(markup.includes(`租户：<code>t1</code> · client：<code>demo-rp</code>`));
});

test("signedOutMarkup：未登录态是纯静态标记，只带一个登录入口", () => {
  const markup = signedOutMarkup();
  assert.ok(markup.includes(`data-testid="signed-out"`));
  assert.ok(markup.includes(`data-testid="sign-in"`));
  assert.ok(!markup.includes("signed-in"));
});

test("main.ts 不再自己拼标记：唯一写 innerHTML 的地方是 view.ts", () => {
  const source = readFileSync(new URL("./main.ts", import.meta.url), "utf8");
  assert.ok(!source.includes("innerHTML"), "main.ts 不得直接写 innerHTML");
  for (const tag of ["<section", "<code", "<button"]) {
    assert.ok(!source.includes(tag), `main.ts 不得内联标记 ${tag}`);
  }
});
