// console 的邮件链接规则与 packages/go/platform/pagelinks 共用
// testdata/cases.json；登录握手规则已迁到 @iam/sdk-js/hosted-login.ts。
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { validateLoginBase } from "@iam/sdk-js";
import { resolvePageURL, validatePageBase, type PageLinkErrorCode } from "./page-links.ts";

type BaseCase = { name: string; base: string; ok?: boolean; code?: PageLinkErrorCode };
type LinkCase = { name: string; base: string; path: string; tenant: string; token: string; want: string };

const raw = readFileSync(
  new URL("../../../packages/go/platform/pagelinks/testdata/cases.json", import.meta.url),
  "utf8",
);
const cases = JSON.parse(raw) as {
  bases: BaseCase[];
  links: LinkCase[];
  invalidTenant: LinkCase[];
};

test("shared base validation cases", () => {
  for (const tc of cases.bases) {
    const got = validatePageBase(tc.base);
    if (tc.ok) {
      assert.equal(got, null, tc.name);
    } else {
      assert.equal(got, tc.code, tc.name);
    }
  }
});

test("base 校验直接复用 SDK 规则，不再维护第二份实现", () => {
  const bases = [
    ...cases.bases.map((tc) => tc.base),
    "https://pages.example.com",
    "https://pages.acme.test",
    "ftp://login.acme.com",
    "",
  ];
  for (const base of bases) {
    assert.equal(validatePageBase(base), validateLoginBase(base), base);
  }
});

test("shared link assembly cases", () => {
  for (const tc of cases.links) {
    const result = resolvePageURL(tc.base, tc.path, tc.tenant, tc.token);
    assert.equal(result.ok, true, tc.name);
    if (!result.ok) continue;
    assert.equal(result.url, tc.want, tc.name);
    assert.ok(!result.url.includes("api_base"), tc.name);
    assert.ok(!result.url.includes("issuer"), tc.name);
  }
});

test("shared invalid tenant cases", () => {
  for (const tc of cases.invalidTenant) {
    const result = resolvePageURL(tc.base, tc.path, tc.tenant, tc.token);
    assert.equal(result.ok, false, tc.name);
    if (!result.ok) assert.equal(result.code, "tenant_missing", tc.name);
  }
});
