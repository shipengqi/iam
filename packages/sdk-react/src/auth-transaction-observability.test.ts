// FE-05 回归：状态可见性（busy 在 IO 前发布）与提交重入守卫。
// 运行：pnpm --filter @iam/sdk-react test

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createFetchClient, jsonError, jsonOK } from "./test-fetch-client.ts";
import type { AuthIntent, AuthState, AuthTransaction } from "./ports.ts";

const loginIntent = (overrides: Partial<Extract<AuthIntent, { kind: "login" }>> = {}): AuthIntent => ({
  kind: "login",
  identifier: "alice",
  password: "pw-123",
  sso: false,
  ...overrides,
});

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

test("TestBusyPublishedBeforeIOCompletes: busy 在发起 IO 前同步发布", async (t) => {
  const gate = deferred<Response>();
  const env = createFetchClient({ "/api/v1/auth/login": () => gate.promise });
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  const published: boolean[] = [];
  tx.subscribe(() => published.push(tx.state.busy));

  const pending = tx.submit(loginIntent());
  assert.equal(tx.state.busy, true, "请求尚未返回时页面必须已看到 busy");
  assert.deepEqual(published, [true], "busy 变化必须同步通知订阅者，而不是等 promise 落地");

  gate.resolve(jsonOK({ user_id: "u1" }));
  const result = await pending;
  assert.equal(result.status, "success");
  assert.equal(tx.state.busy, false);
  assert.deepEqual(published, [true, false], "收尾必须再通知一次 busy=false");
});

test("TestReentrantSubmitIgnoredWhileBusy: 在途期间的重入被丢弃且不改写状态", async (t) => {
  const gate = deferred<Response>();
  const env = createFetchClient({ "/api/v1/auth/login": () => gate.promise });
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  const first = tx.submit(loginIntent());
  const snapshotWhileBusy = tx.state;

  const second = await tx.submit(loginIntent({ password: "clicked-twice" }));
  assert.equal(second.status, "ignored", "重入必须是 ignored，不能伪装成失败");
  assert.equal(tx.state, snapshotWhileBusy, "重入不得替换快照");
  assert.equal(tx.state.busy, true, "重入不得提前清 busy");
  assert.equal(tx.state.error, null, "重入不得写入错误态");
  assert.equal(
    env.calls.filter((call) => call.path === "/api/v1/auth/login").length,
    1,
    "重入不得产生第二次 IO",
  );

  gate.resolve(jsonOK({ user_id: "u1" }));
  const result = await first;
  assert.equal(result.status, "success");
  assert.equal(tx.state.busy, false);
});

test("TestValidationFailureNeverPublishesBusy: 校验失败不闪现 busy，仍零 IO", async (t) => {
  const env = createFetchClient();
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  const busyStates: boolean[] = [];
  tx.subscribe(() => busyStates.push(tx.state.busy));

  const result = await tx.submit(loginIntent({ password: "" }));
  assert.equal(result.status, "failed");
  assert.deepEqual(busyStates, [false], "只应有一个「写入错误态」通知，busy 从未变成 true");
  assert.equal(env.calls.length, 0);
});

test("TestResetWithoutChangesDoesNotNotify: reset 幂等，避免挂载时渲染循环", (t) => {
  const env = createFetchClient();
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  let notifications = 0;
  tx.subscribe(() => {
    notifications += 1;
  });
  const snapshot = tx.state;

  tx.reset();
  tx.reset();

  assert.equal(notifications, 0, "无变化的写入不得通知");
  assert.equal(tx.state, snapshot, "无变化不换快照");
});

test("TestFailurePublishesNewSnapshot: 失败也换快照并通知，快照携带错误与收尾后的 busy", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("LOGIN_LOCKED", "账号已锁定", undefined, 423),
  });
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  const before = tx.state;
  const snapshots: AuthState[] = [];
  tx.subscribe(() => snapshots.push(tx.state));

  await tx.submit(loginIntent());

  assert.ok(tx.state !== before, "状态变化必须换新快照，绑定层才能靠引用比较重渲染");
  assert.ok(snapshots.length >= 2, "至少通知 busy=true 与收尾两轮");
  const last = snapshots[snapshots.length - 1]!;
  assert.equal(last.error?.code, "LOGIN_LOCKED");
  assert.equal(last.busy, false);
});

test("TestChallengePublishedBeforeNavigate: 导航到 mfa 前挑战已进入快照", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("NEEDS_MFA", "mfa required", { mfa_token: "challenge_1" }, 401),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const navigate = effects.navigate.bind(effects);
  let tx!: AuthTransaction;
  const seen: string[] = [];
  effects.navigate = (screen) => {
    seen.push(`${screen}:${tx.state.challenge?.token ?? "none"}`);
    navigate(screen);
  };
  tx = createAuthTransaction(env.client, effects);

  const result = await tx.submit(loginIntent());
  assert.equal(result.status, "mfa-required");
  assert.deepEqual(seen, ["mfa:challenge_1"], "mfa 页挂载时必须能直接读到挑战");
});

test("TestUnsubscribeStopsNotifications: 退订后不再收到通知", async (t) => {
  const env = createFetchClient();
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  let notifications = 0;
  const off = tx.subscribe(() => {
    notifications += 1;
  });

  await tx.submit({ kind: "forgotPassword", identifier: "alice" });
  assert.ok(notifications > 0, "订阅期间应收到通知");

  off();
  const frozen = notifications;
  tx.reset();
  assert.equal(notifications, frozen, "退订后不得再收到通知");
});
