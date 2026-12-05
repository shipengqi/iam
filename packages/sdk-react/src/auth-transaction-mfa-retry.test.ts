import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createMemoryOperations } from "./memory-operations.ts";
import type { LoginOutcome, MfaChallenge } from "./ports.ts";

const needsMfa: LoginOutcome = {
  challenge: { token: "challenge_1", origin: "login", purpose: "login", availableFactors: [] },
};
const mfaIntent = { kind: "mfa" as const, code: "000000" };

function retryChallenge(token: string, purpose: MfaChallenge["purpose"] = "login"): MfaChallenge {
  return { token, origin: "login", purpose, availableFactors: [] };
}

test("TestMfaInvalidCodeReplacesChallengeTokenAndNeverAuthorizes", async () => {
  const ops = createMemoryOperations({
    login: needsMfa,
    verifyMfa: { ok: false, challenge: retryChallenge("challenge_2") },
  });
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

test("TestRecoveryCodeEntersRestrictedRebind", async () => {
  const ops = createMemoryOperations({
    login: needsMfa,
    verifyMfa: { ok: false, challenge: retryChallenge("challenge_recovery", "enroll") },
  });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  await tx.submit({ kind: "login", identifier: "alice", password: "pw", sso: false });

  // 恢复码（9 位）与 TOTP 走同一个 code 字段，分支由服务端返回的受限挑战决定。
  const result = await tx.submit({ kind: "mfa", code: "AAAA-BBBB" });
  assert.equal(result.status, "failed", "受限重绑尚未完成，绝不交付凭据");
  assert.equal(tx.state.challenge?.purpose, "enroll");
  assert.equal(tx.state.challenge?.token, "challenge_recovery");
  assert.equal(tx.state.enrollment, null, "进入新一轮重绑必须清掉旧绑定视图");
  assert.deepEqual(effects.navigations, ["mfa", "mfa"]);
  assert.equal(effects.assigns.length, 0, "恢复码不能直接升级为完整会话");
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
