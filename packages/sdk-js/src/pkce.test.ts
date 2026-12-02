// PKCE 唯一算法测试：S256、字节长度、键命名空间与一次性 verifier。
// @ts-ignore -- Node 22 内置 runner，workspace 未装 @types/node
import assert from "node:assert/strict";
// @ts-ignore -- Node 22 内置 runner，workspace 未装 @types/node
import { test } from "node:test";
import {
  base64url, challengeFor, createPKCE, createPKCESession, pkceKeys, type PKCEStorage,
} from "./pkce.ts";

function memoryStorage(): PKCEStorage {
  const values = new Map<string, string>();
  return {
    get: (key) => values.get(key) ?? null,
    set: (key, value) => { values.set(key, value); },
    remove: (key) => { values.delete(key); },
  };
}

test("base64url 与 S256 challenge 符合 RFC 7636 向量", async () => {
  assert.equal(base64url(new Uint8Array([251, 255, 254])), "-__-");
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  assert.equal(await challengeFor(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
});

test("createPKCE 生成 32 字节 verifier 与 16 字节 state/nonce", async () => {
  const params = await createPKCE();
  assert.equal(params.verifier.length, 43);
  assert.equal(params.state.length, 22);
  assert.equal(params.nonce.length, 22);
  assert.equal(params.challenge, await challengeFor(params.verifier));
});

test("pkceKeys 按 owner 隔离，同源应用不会互相覆盖", () => {
  const consoleKeys = pkceKeys("console");
  const sdkKeys = pkceKeys("sdk-js");
  assert.deepEqual(consoleKeys, {
    verifier: "iam_pkce_console_verifier",
    state: "iam_pkce_console_state",
    nonce: "iam_pkce_console_nonce",
  });
  assert.notEqual(consoleKeys.verifier, sdkKeys.verifier);
  assert.notEqual(consoleKeys.state, sdkKeys.state);
});

test("一次会话：state 校验、verifier 单次消费、nonce 单次消费", async () => {
  const storage = memoryStorage();
  const keys = pkceKeys("console");
  const session = createPKCESession(keys, storage);
  const params = await session.begin();
  assert.equal(storage.get(keys.verifier), params.verifier);
  assert.equal(storage.get(keys.state), params.state);

  assert.equal(session.take("attacker"), null, "state 不匹配不能换 verifier");
  const consumed = session.take(params.state);
  assert.deepEqual(consumed, { verifier: params.verifier, nonce: params.nonce });
  assert.equal(session.take(params.state), null, "同一 state 不可重放");
  assert.equal(storage.get(keys.verifier), null);
  assert.equal(storage.get(keys.state), null);

  await session.begin();
  assert.ok(session.takeNonce());
  assert.equal(session.takeNonce(), null, "nonce 只能取一次");
  session.clear();
  assert.equal(storage.get(keys.nonce), null);
});
