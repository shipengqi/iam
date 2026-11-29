import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createMemoryOperations } from "./memory-operations.ts";
import type { ChallengeOrVoid } from "./ports.ts";

const needsMfa: ChallengeOrVoid = { needsMfa: { token: "challenge_1" } };
const mfaIntent = { kind: "mfa" as const, code: "000000", recovery: false };

test("TestMfaInvalidCodeReplacesChallengeTokenAndNeverAuthorizes", async () => {
  const ops = createMemoryOperations({ login: needsMfa, verifyMfa: { ok: false, retryToken: "challenge_2" } });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  await tx.submit({ kind: "login", identifier: "alice", password: "pw", sso: false });

  const result = await tx.submit(mfaIntent);
  assert.equal(result.status, "failed");
  assert.equal(tx.state.challenge?.token, "challenge_2", "必须用后端重签的 token 续试");
  assert.equal(effects.assigns.length, 0, "验证码错误绝不跳转授权页");
  assert.ok(ops.calls.includes("verifyMfa|000000|challenge_1"));
});

test("TestMfaExhaustedClearsChallenge", async () => {
  const ops = createMemoryOperations({ login: needsMfa, verifyMfa: { ok: false } });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  await tx.submit({ kind: "login", identifier: "alice", password: "pw", sso: false });

  const result = await tx.submit(mfaIntent);
  assert.equal(result.status, "failed");
  assert.equal(tx.state.challenge, null, "挑战作废后必须清空，要求重新输密码");
  assert.equal(effects.assigns.length, 0);
});

test("TestMfaSuccessClearsChallengeAndAuthorizes", async () => {
  const ops = createMemoryOperations({ login: needsMfa });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  await tx.submit({ kind: "login", identifier: "alice", password: "pw", sso: false });

  const result = await tx.submit(mfaIntent);
  assert.equal(result.status, "success");
  assert.equal(tx.state.challenge, null);
  assert.equal(effects.assigns.length, 1);
});
