// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { verifyIDToken, requestOAuth, clearIDTokenCache } from "./oauth.ts";
import { oidcFixture } from "../test-support/oidc.ts";
import { IAMClient } from "./client.ts";

test("FE-25: metadata expires and an unknown kid reloads JWKS once for concurrent callers", async (ctx: any) => {
  const issuer = "https://rotation.example/t/t1";
  const first = await oidcFixture(issuer, "rp", "nonce", {}, "first");
  const second = await oidcFixture(issuer, "rp", "nonce", {}, "second");
  const original = globalThis.fetch;
  try {
    globalThis.fetch = first.fetcher;
    await verifyIDToken(first.idToken, issuer, "rp", "nonce");
    globalThis.fetch = second.fetcher;
    await Promise.all(Array.from({ length: 5 }, () => verifyIDToken(second.idToken, issuer, "rp", "nonce")));
    assert.equal(second.calls.length, 1, "unknown kid reloads only JWKS, not discovery");
    const now = Date.now();
    ctx.mock.method(Date, "now", () => now + 301_000);
    await verifyIDToken(second.idToken, issuer, "rp", "nonce");
    assert.equal(second.calls.length, 3, "TTL expiration fetches fresh metadata and keys");
  } finally { globalThis.fetch = original; }
});

test("FE-25: refresh rejects a changed subject before credentials can be stored", async () => {
  const issuer = "https://continuity.example/t/t1";
  const old = await oidcFixture(issuer, "rp", "nonce", { exp: 1 });
  const fresh = await oidcFixture(issuer, "rp", "nonce", { sub: "other-user" });
  const original = globalThis.fetch;
  try {
    globalThis.fetch = fresh.fetcher;
    const client = new IAMClient({ baseURL: "https://continuity.example", tenantID: "t1", clientID: "rp", redirectURI: "https://rp.example/" });
    await assert.rejects(() => client.refreshToken("rt", "request", old.idToken), (error: any) => error.code === "INVALID_ID_TOKEN");
  } finally { globalThis.fetch = original; }
});

test("FE-25: malformed ID token values always yield IAMError", async () => {
  const encode = (value: unknown) => btoa(JSON.stringify(value));
  for (const token of [null, 42, `${encode(null)}.${encode(null)}.AA`, `${encode({alg:"RS256",kid:"k"})}.${encode(null)}.AA`]) {
    await assert.rejects(() => verifyIDToken(token as string, "https://auth.example", "rp"), (e: any) => e.code === "INVALID_ID_TOKEN");
  }
});

test("FE-25: concurrent verification shares discovery and JWKS", async () => {
  const original = globalThis.fetch;
  const issuer = "https://cache.example/t/t1";
  const fixture = await oidcFixture(issuer, "rp", "nonce");
  try {
    globalThis.fetch = fixture.fetcher;
    await Promise.all(Array.from({length: 5}, () => verifyIDToken(fixture.idToken, issuer, "rp", "nonce")));
    assert.equal(fixture.calls.length, 2);
  } finally { globalThis.fetch = original; }
});

test("ID Token verifies RS256 signature, issuer, RP, nonce and expiry",async()=> {
 const original=globalThis.fetch;const issuer="https://auth.example/t/t1";
  try {
   for(const overrides of [{},{iss:"https://foreign.example"},{aud:["other"]},{nonce:"other"},{exp:1}]) {
    clearIDTokenCache();
   const fixture=await oidcFixture(issuer,"rp","nonce",overrides);globalThis.fetch=fixture.fetcher;
   if(Object.keys(overrides).length===0) {assert.equal((await verifyIDToken(fixture.idToken,issuer,"rp","nonce")).sub,"u1");}
   else {await assert.rejects(()=>verifyIDToken(fixture.idToken,issuer,"rp","nonce"),(e:any)=>e.code==="INVALID_ID_TOKEN");}
  }
   clearIDTokenCache();
   const fixture=await oidcFixture(issuer,"rp","nonce");globalThis.fetch=fixture.fetcher;
  const parts=fixture.idToken.split(".");parts[2]=(parts[2][0]==="A"?"B":"A")+parts[2].slice(1);
  await assert.rejects(()=>verifyIDToken(parts.join("."),issuer,"rp","nonce"),(e:any)=>e.code==="INVALID_ID_TOKEN");
 } finally {globalThis.fetch=original;}
});
test("OAuth faults retain retryable state and business envelopes are rejected",async()=> {
 const original=globalThis.fetch;
 try {
  globalThis.fetch=async()=>new Response(JSON.stringify({error:"temporarily_unavailable"}),{status:503});
  await assert.rejects(()=>requestOAuth("https://auth.example/token"),(e:any)=>e.code==="STATE_UNAVAILABLE");
  globalThis.fetch=async()=>new Response(JSON.stringify({success:true,data:{access_token:"x"}}),{status:200});
  await assert.rejects(()=>requestOAuth("https://auth.example/token"),(e:any)=>e.code==="INVALID_RESPONSE");
 } finally {globalThis.fetch=original;}
});

test("OAuth 网络异常统一成 STATE_UNAVAILABLE 且不泄漏底层原文",async()=> {
 const original=globalThis.fetch;
 try {
  globalThis.fetch=async()=>{ throw new Error("ECONNRESET secret"); };
  await assert.rejects(()=>requestOAuth("https://auth.example/token"),(e:any)=>e.code==="STATE_UNAVAILABLE" && e.message==="网络请求失败，请稍后重试");
 } finally {globalThis.fetch=original;}
});
