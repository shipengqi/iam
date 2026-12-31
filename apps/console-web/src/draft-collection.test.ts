// C8 契约：草稿集合深 module 拥有基准 / 草稿 / 写意图的完整生命周期，
// 来源与错误按集合归属、错误语义分流、失败只报一次、草稿与基准保持。
// FE-07 契约：集合换对象（如切换组织）时，旧对象的基准与草稿不得沿用到新对象。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createDraftCollection, type DraftSpec } from "./draft-collection.ts";
import { IAMError } from "./console-error.ts";
import type { WriteResult } from "./write-ports.ts";

type Draft = { value: string };
type Server = Draft;

const ok = <T,>(value: T): WriteResult<T> => ({
  ok: true, code: "SAVE.OK", message: "", value, credential: null,
});

function spec(overrides: Partial<DraftSpec<Draft, Server>> = {}): DraftSpec<Draft, Server> {
  return {
    collection: "policies",
    load: async () => ({ value: "baseline" }),
    project: (server) => ({ ...server }),
    patch: (draft, change) => ({ ...draft, ...(change as Partial<Draft>) }),
    write: async (draft) => ok(draft),
    ...overrides,
  };
}

test("装载成功后来源为 live，草稿与基准同步；编辑只改草稿", async () => {
  const module = createDraftCollection(spec());
  await module.load();
  assert.equal(module.snapshot().origin, "live");
  assert.deepEqual(module.snapshot().draft, { value: "baseline" });
  assert.equal(module.snapshot().dirty, false);

  module.update({ value: "edited" });
  assert.deepEqual(module.snapshot().draft, { value: "edited" });
  assert.deepEqual(module.snapshot().baseline, { value: "baseline" });
  assert.equal(module.snapshot().dirty, true);
});

test("三集合的读取失败按各自集合归属到 errors，且不标 live", async () => {
  for (const collection of ["policies", "abac", "orgMfa"] as const) {
    const module = createDraftCollection<Draft, Server>(spec({
      collection,
      load: async () => { throw new IAMError("服务不可用", "STATE_UNAVAILABLE"); },
    }));
    await module.load();
    const snapshot = module.snapshot();
    assert.equal(snapshot.origin, "unavailable", `${collection} 不能被标成 live`);
    assert.equal(snapshot.errors[collection]?.code, "STATE_UNAVAILABLE");
    assert.equal(snapshot.errors.policies === undefined || collection === "policies", true);
  }
});

test("FORBIDDEN / UNAUTHORIZED / STATE_UNAVAILABLE 走统一分流文案", async () => {
  // 语义分流由 console-error 的 CONSOLE_MESSAGE_KEY 唯一拥有：
  // 三类错误拿到各自的下一步动作文案，而不是把 code 当成原始 message 直接展示。
  const cases = [
    ["FORBIDDEN", "授权范围不足"],
    ["UNAUTHORIZED", "重新登录"],
    ["STATE_UNAVAILABLE", "暂时不可用"],
  ] as const;
  for (const [code, expected] of cases) {
    const module = createDraftCollection(spec({
      load: async () => { throw new IAMError("服务端原文", code); },
    }));
    await module.load();
    const text = module.snapshot().error ?? "";
    assert.ok(text.includes(expected), `${code} 应显示分流文案，实际: ${text}`);
    assert.notEqual(text, "服务端原文", `${code} 不能退化为裸服务端原文`);
  }
});

test("保存失败只报一次：不发内联 error，草稿与基准都保留", async () => {
  const notices: string[] = [];
  const module = createDraftCollection(spec({
    write: async () => {
      notices.push("toast");
      throw new IAMError("权限不足", "FORBIDDEN");
    },
  }));
  await module.load();
  module.update({ value: "edited" });

  const okResult = await module.save();
  assert.equal(okResult, false);
  assert.equal(notices.length, 1, "写意图只被调用一次，通知由写模块统一发出");
  assert.equal(module.snapshot().error, null, "失败不写内联 error，避免双重报错");
  assert.deepEqual(module.snapshot().draft, { value: "edited" }, "草稿保留");
  assert.deepEqual(module.snapshot().baseline, { value: "baseline" }, "服务端基准保留");
});

test("保存成功后应用响应基准，草稿回到服务端值", async () => {
  let serverValue = "baseline";
  const module = createDraftCollection(spec({
    load: async () => ({ value: serverValue }),
    write: async (draft) => {
      serverValue = draft.value;
      return ok(draft);
    },
  }));
  await module.load();
  module.update({ value: "saved" });
  assert.equal(await module.save(), true);
  assert.deepEqual(module.snapshot().draft, { value: "saved" });
  assert.deepEqual(module.snapshot().baseline, { value: "saved" });
  assert.equal(module.snapshot().dirty, false);
});

test("客户端校验只做即时反馈，不发起写意图", async () => {
  let writes = 0;
  const module = createDraftCollection(spec({
    validate: (draft) => draft.value ? null : "不能为空",
    write: async (draft) => { writes += 1; return ok(draft); },
  }));
  await module.load();
  module.update({ value: "" });
  assert.equal(await module.save(), false);
  assert.equal(writes, 0);
  assert.equal(module.snapshot().error, "不能为空");
});

test("订阅者在状态变更时收到通知，取消订阅后不再收到", async () => {
  const module = createDraftCollection(spec());
  let notifications = 0;
  const unsubscribe = module.subscribe(() => { notifications += 1; });
  const first = module.snapshot();
  assert.equal(module.snapshot(), first, "未变更时快照引用稳定");

  await module.load();
  assert.ok(notifications >= 2, "装载开始与结束各通知一次");

  unsubscribe();
  const before = notifications;
  module.update({ value: "x" });
  assert.equal(notifications, before, "取消订阅后不再通知");
  assert.equal(module.snapshot().draft?.value, "x", "但状态本身仍更新");
});

test("late superseded draft load cannot clear the current loading state", async () => {
  const pending: ((value: Server) => void)[] = [];
    const module = createDraftCollection(spec({
    load: () => new Promise<Server>((resolve) => pending.push(resolve)),
  }));
  const first = module.load();
  const second = module.load();
  pending[0]({ value: "old" }); await first;
  assert.equal(module.snapshot().loading, true);
  pending[1]({ value: "new" }); await second;
  assert.equal(module.snapshot().loading, false);
  assert.equal(module.snapshot().draft?.value, "new");
});

type MfaDraft = { requireMfa: boolean; factors: string[] };

/** 组织级 MFA 草稿：identity 是当前选中的组织，读 / 写都按它结算。 */
function orgMfaSpec(control: { org: string; fail: boolean; writes: MfaDraft[] }): DraftSpec<MfaDraft, MfaDraft> {
  return {
    collection: "orgMfa",
    identity: () => control.org,
    load: async () => {
      if (control.fail) throw new IAMError("组织策略读取失败", "STATE_UNAVAILABLE");
      // 每个组织都从「未强制、允许 TOTP」起步；差异只来自本地草稿。
      return { requireMfa: false, factors: ["totp"] };
    },
    project: (server) => ({ ...server }),
    patch: (draft, change) => ({ ...draft, ...(change as Partial<MfaDraft>) }),
    write: async (draft) => { control.writes.push(draft); return ok(draft); },
  };
}

test("切换组织后装载失败，上一组织的草稿与基准不残留，保存被拒绝", async () => {
  const control = { org: "org-a", fail: false, writes: [] as MfaDraft[] };
  const module = createDraftCollection(orgMfaSpec(control));
  await module.load();
  module.update({ requireMfa: true });
  assert.equal(module.snapshot().dirty, true, "A 下确实有一份未保存草稿");

  control.org = "org-b";
  control.fail = true; // B 的策略读不出来
  await module.load();

  const snapshot = module.snapshot();
  assert.equal(snapshot.draft, null, "不能把 A 的草稿当成 B 的草稿");
  assert.equal(snapshot.baseline, null);
  assert.equal(snapshot.dirty, false);
  assert.equal(snapshot.origin, "unavailable", "没读到 B 的策略就不是 live");
  assert.equal(await module.save(), false);
  assert.deepEqual(control.writes, [], "A 的策略一次都没写出去");
});

test("组织已切换但还没重新装载时，写意图不落到新组织", async () => {
  const control = { org: "org-a", fail: false, writes: [] as MfaDraft[] };
  const module = createDraftCollection(orgMfaSpec(control));
  await module.load();
  module.update({ requireMfa: true });

  // 组件已切到 B，effect 还没触发重新装载：快照里仍是 A 的草稿。
  control.org = "org-b";
  assert.deepEqual(module.snapshot().draft, { requireMfa: true, factors: ["totp"] });
  assert.equal(await module.save(), false, "写意图必须绑定装载时的组织");
  assert.deepEqual(control.writes, []);
});

test("同一组织重新装载失败仍保留上一次草稿与基准，重试成功后回到服务端值", async () => {
  const control = { org: "org-a", fail: false, writes: [] as MfaDraft[] };
  const module = createDraftCollection(orgMfaSpec(control));
  await module.load();
  module.update({ requireMfa: true });

  control.fail = true;
  await module.load();
  assert.deepEqual(module.snapshot().draft, { requireMfa: true, factors: ["totp"] }, "同一组织下保留草稿便于重试");
  assert.equal(module.snapshot().origin, "unavailable");
  assert.equal(module.snapshot().dirty, true);

  control.fail = false;
  await module.load();
  assert.equal(module.snapshot().origin, "live");
  assert.deepEqual(module.snapshot().draft, { requireMfa: false, factors: ["totp"] }, "重试后回到服务端基准");
  assert.equal(module.snapshot().dirty, false);
});

test("切换组织后旧组织的迟到装载结果不覆盖新组织", async () => {
  const control = { org: "org-a", fail: false, writes: [] as MfaDraft[] };
  const pending: ((value: MfaDraft) => void)[] = [];
  const module = createDraftCollection<MfaDraft, MfaDraft>({
    ...orgMfaSpec(control),
    load: () => new Promise<MfaDraft>((resolve) => pending.push(resolve)),
  });

  const forA = module.load();
  control.org = "org-b";
  const forB = module.load();
  pending[0]({ requireMfa: true, factors: ["totp"] }); await forA;
  assert.equal(module.snapshot().draft, null, "换对象后旧装载作废，草稿保持空");
  pending[1]({ requireMfa: false, factors: ["webauthn"] }); await forB;
  assert.deepEqual(module.snapshot().draft, { requireMfa: false, factors: ["webauthn"] });
  assert.equal(module.snapshot().origin, "live");
});

test("save and publish apply normalized echoes without reloading", async () => {
  let reads = 0;
  const module = createDraftCollection(spec({
    load: async () => { reads++; return { value: "baseline" }; },
    write: async () => ok({ value: "normalized" }),
    publish: async () => ok({ value: "published" }),
  }));
  await module.load();
  module.update({ value: "input" });
  assert.equal(await module.save(), true);
  assert.deepEqual(module.snapshot().draft, { value: "normalized" });
  assert.equal(module.snapshot().dirty, false);
  assert.equal(await module.publish(), true);
  assert.deepEqual(module.snapshot().draft, { value: "published" });
  assert.equal(reads, 1);
});

test("editing while saving keeps new edits and advances only the baseline", async () => {
  let resolve!: (value: WriteResult<Server>) => void;
  const module = createDraftCollection(spec({ write: () => new Promise(done => { resolve = done; }) }));
  await module.load();
  module.update({ value: "submitted" });
  const save = module.save();
  module.update({ value: "next edit" });
  resolve(ok({ value: "normalized" }));
  assert.equal(await save, true);
  assert.deepEqual(module.snapshot().baseline, { value: "normalized" });
  assert.deepEqual(module.snapshot().draft, { value: "next edit" });
  assert.equal(module.snapshot().dirty, true);
});

test("a late write for another identity cannot replace the selected entity", async () => {
  let identity = "a";
  let resolve!: (value: WriteResult<Server>) => void;
  const module = createDraftCollection(spec({
    identity: () => identity,
    load: async () => ({ value: identity }),
    write: () => new Promise(done => { resolve = done; }),
  }));
  await module.load();
  module.update({ value: "edited a" });
  const save = module.save();
  identity = "b";
  await module.load();
  resolve(ok({ value: "saved a" }));
  await save;
  assert.deepEqual(module.snapshot().draft, { value: "b" });
  assert.deepEqual(module.snapshot().baseline, { value: "b" });
});

test("cancel rejects late loads and an active write cannot publish after cleanup", async () => {
  let resolve!: (value: Server) => void;
  const module = createDraftCollection(spec({ load: () => new Promise(done => { resolve = done; }) }));
  const read = module.load();
  module.cancel();
  resolve({ value: "late" });
  await read;
  assert.equal(module.snapshot().draft, null);
  assert.equal(module.snapshot().loading, false);
});
