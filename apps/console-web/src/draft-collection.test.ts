// C8 契约：草稿集合深 module 拥有基准 / 草稿 / 写意图的完整生命周期，
// 来源与错误按集合归属、错误语义分流、失败只报一次、草稿与基准保持。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createDraftCollection, type DraftSpec } from "./draft-collection.ts";
import { IAMError } from "./console-error.ts";
import type { WriteResult } from "./write-ports.ts";

type Draft = { value: string };
type Server = Draft;

const ok = (value: unknown): WriteResult => ({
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

test("保存成功后重新装载基准，草稿回到服务端值", async () => {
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
  const loading: boolean[] = [];
  const module = createDraftCollection(spec({
    load: () => new Promise<Server>((resolve) => pending.push(resolve)),
    onLoadingChange: (value) => loading.push(value),
  }));
  const first = module.load();
  const second = module.load();
  pending[0]({ value: "old" }); await first;
  assert.equal(module.snapshot().loading, true);
  assert.equal(loading.includes(false), false);
  pending[1]({ value: "new" }); await second;
  assert.equal(module.snapshot().loading, false);
  assert.equal(module.snapshot().draft?.value, "new");
  assert.deepEqual(loading, [true, true, false]);
});
