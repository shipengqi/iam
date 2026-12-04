// Go 与前端共用 packages/go/platform/pagelinks/testdata/cases.json，
// 防止两套链接规则漂移。
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  LOGIN_REDIRECT_KEYS, resolveLoginRedirect, resolvePageURL, validatePageBase,
  type PageLinkErrorCode,
} from "./page-links.ts";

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

const handshake = {
  tenantID: "t1", clientID: "console", redirectURI: "https://console.acme.test/",
  resource: "iam-admin", state: "s", nonce: "n", challenge: "c",
};

test("login redirect 只输出白名单键，认证地址不进入 URL", () => {
  const result = resolveLoginRedirect(
    "https://login.acme.com?api_base=https://evil.test#frag", "/login", handshake,
  );
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const url = new URL(result.url);
  assert.equal(url.origin + url.pathname, "https://login.acme.com/login");
  assert.deepEqual([...url.searchParams.keys()].sort(), [...LOGIN_REDIRECT_KEYS].sort());
  assert.equal(url.searchParams.get("api_base"), null);
  assert.equal(url.searchParams.get("issuer"), null);
  assert.equal(url.searchParams.get("code_verifier"), null);
});

test("login redirect 与邮件链接共用同一份 base 校验", () => {
  for (const base of ["https://pages.example.com", "https://pages.acme.test", "ftp://login.acme.com", ""]) {
    const expected = validatePageBase(base);
    const result = resolveLoginRedirect(base, "/login", handshake);
    assert.equal(result.ok, false, base);
    if (!result.ok) assert.equal(result.code, expected, base);
  }
  const noTenant = resolveLoginRedirect("https://login.acme.com", "/login", { ...handshake, tenantID: "" });
  assert.equal(noTenant.ok, false);
  if (!noTenant.ok) assert.equal(noTenant.code, "tenant_missing");
});

test("session_expired 只在显式标记时出现", () => {
  const plain = resolveLoginRedirect("https://login.acme.com", "/login", handshake);
  const expired = resolveLoginRedirect("https://login.acme.com", "/login", { ...handshake, sessionExpired: true });
  assert.ok(plain.ok && expired.ok);
  if (plain.ok && expired.ok) {
    assert.equal(new URL(plain.url).searchParams.has("session_expired"), false);
    assert.equal(new URL(expired.url).searchParams.get("session_expired"), "1");
  }
});
