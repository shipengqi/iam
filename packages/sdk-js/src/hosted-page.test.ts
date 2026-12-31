// Shared JS/Go hosted-page contract.
// @ts-ignore -- Node's built-in test runner supplies these modules.
import assert from "node:assert/strict";
// @ts-ignore
import { readFileSync } from "node:fs";
// @ts-ignore
import { test } from "node:test";
import { hostedPageURL, validateLoginBase, type HostedPageErrorCode } from "./index.ts";

type BaseCase = { name: string; base: string; ok?: boolean; code?: HostedPageErrorCode };
type LinkCase = { name: string; base: string; path: string; tenant: string; token: string; want: string };

const raw = readFileSync(
  new URL("../../go/platform/pagelinks/testdata/cases.json", import.meta.url),
  "utf8",
);
const cases = JSON.parse(raw) as {
  bases: BaseCase[];
  links: LinkCase[];
  invalidTenant: LinkCase[];
};

test("shared base validation cases", () => {
  for (const tc of cases.bases) {
    const got = validateLoginBase(tc.base);
    if (tc.ok) {
      assert.equal(got, null, tc.name);
    } else {
      assert.equal(got, tc.code, tc.name);
    }
  }
});

test("shared link assembly cases", () => {
  for (const tc of cases.links) {
    const url = hostedPageURL({ loginBase: tc.base, tenantID: tc.tenant }, tc.path, tc.token);
    assert.equal(url, tc.want, tc.name);
    assert.ok(!url.includes("api_base"), tc.name);
    assert.ok(!url.includes("issuer"), tc.name);
  }
});

test("shared invalid tenant cases", () => {
  for (const tc of cases.invalidTenant) {
    assert.throws(() => hostedPageURL({ loginBase: tc.base, tenantID: tc.tenant }, tc.path, tc.token),
      (error: any) => error.code === "VALIDATION_ERROR" && error.details.code === "tenant_missing", tc.name);
  }
});

test("paths cannot inject queries, fragments or escape the hosted deployment prefix", () => {
  for (const path of ["login", "//evil.com", "/../login", "/login?client_id=evil", "/login#evil"]) {
    assert.throws(() => hostedPageURL({ loginBase: "https://pages.acme.com/iam", tenantID: "t1" }, path));
  }
});
