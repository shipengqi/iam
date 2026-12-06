// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { verifyIDToken, requestOAuth } from "./oauth.ts";
import { oidcFixture } from "../test-support/oidc.ts";

test("ID Token verifies RS256 signature, issuer, RP, nonce and expiry",async()=> {
 const original=globalThis.fetch;const issuer="https://auth.example/t/t1";
 try {
  for(const overrides of [{},{iss:"https://foreign.example"},{aud:["other"]},{nonce:"other"},{exp:1}]) {
   const fixture=await oidcFixture(issuer,"rp","nonce",overrides);globalThis.fetch=fixture.fetcher;
   if(Object.keys(overrides).length===0) {assert.equal((await verifyIDToken(fixture.idToken,issuer,"rp","nonce")).sub,"u1");}
   else {await assert.rejects(()=>verifyIDToken(fixture.idToken,issuer,"rp","nonce"),(e:any)=>e.code==="INVALID_ID_TOKEN");}
  }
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
