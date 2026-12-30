// R08：联邦回调一次性继续授权标记的 URL 变换。
import assert from "node:assert/strict";
import { test } from "node:test";
import { consumeFederationCallback, federationReturnURL } from "../../federation-continuation.ts";

test("federationReturnURL keeps handshake query and drops hash/marker", () => {
  const href = "https://pages.example/login?tenant_id=t1&state=s&nonce=n&code_challenge=c&federation_callback=1#frag";
  assert.equal(
    federationReturnURL(href),
    "https://pages.example/login?tenant_id=t1&state=s&nonce=n&code_challenge=c",
  );
});

test("consumeFederationCallback strips marker once and preserves handshake params", () => {
  let href = "https://pages.example/login?tenant_id=t1&state=s&nonce=n&code_challenge=c&federation_callback=1";
  const replaced: string[] = [];
  assert.equal(consumeFederationCallback(href, (url) => { href = url; replaced.push(url); }), true);
  assert.equal(replaced.length, 1);
  const after = new URL(href);
  assert.equal(after.searchParams.get("federation_callback"), null);
  assert.equal(after.searchParams.get("state"), "s");
  assert.equal(after.searchParams.get("nonce"), "n");
  assert.equal(after.searchParams.get("code_challenge"), "c");
  // 第二次消费同一地址不再触发继续授权。
  assert.equal(consumeFederationCallback(href, () => assert.fail("must not replace again")), false);
});

test("consumeFederationCallback ignores absent or malformed marker", () => {
  assert.equal(consumeFederationCallback("https://pages.example/login?state=s", () => assert.fail("no marker")), false);
  assert.equal(consumeFederationCallback("https://pages.example/login?federation_callback=0", () => assert.fail("bad marker")), false);
});
