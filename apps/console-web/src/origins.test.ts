// 概览卡片来源标识的行为测试：部分集合加载失败时，每张卡只能按该集合的
// origins 标识；把 origins 判定改成无脑 live 会直接失败。

import assert from "node:assert/strict";
import { test } from "node:test";
import { fixtureData } from "./test-fixtures/data.ts";
import { emptyOrigins } from "./data.ts";
import type { DataOrigins } from "./data.ts";
import { originLabel, overviewMetrics, resolveLoadErrors, resolveOrigins } from "./origins.ts";
import type { OriginLoadResults } from "./origins.ts";

const partialLoad: OriginLoadResults = {
  orgs: { status: "fulfilled", value: [] },
  users: { status: "rejected", reason: new Error("503") },
  providers: { status: "fulfilled", value: [] },
  scimTokens: { status: "rejected", reason: new Error("503") },
};

function assertCardsMatchOrigins(origins: DataOrigins, expected: readonly (string | null)[]): void {
  const cards = overviewMetrics(fixtureData(), origins);
  assert.deepEqual(
    cards.map((card) => [card.collection, card.origin]),
    [["users", origins.users], ["orgs", origins.orgs], ["apps", origins.apps], ["pending", origins.pending]],
    "每张卡的来源必须取自对应集合",
  );
  assert.deepEqual(cards.map((card) => originLabel(card.origin)), expected, "卡片徽标文案");
}

test("TestOverviewBadgesFollowPartialLoadOrigins: 部分失败时逐卡标识，不靠页脚一刀切", () => {
  // users 上一次是 live，本次加载失败后不能被误降级为 unavailable；apps/pending 尚无数据。
  const previous = emptyOrigins();
  previous.users = "live";
  const origins = resolveOrigins(previous, partialLoad);
  assert.deepEqual(
    [origins.orgs, origins.users, origins.providers, origins.scimTokens],
    ["live", "live", "live", "unavailable"],
  );
  assertCardsMatchOrigins(origins, [null, null, "暂无数据", "暂无数据"]);
});

test("TestOverviewBadgesMarkUnavailableOnFirstFailedLoad: 首次加载失败标记暂无数据 且不冒充 live", () => {
  const origins = resolveOrigins(emptyOrigins(), partialLoad);
  assert.deepEqual(
    [origins.orgs, origins.users, origins.providers, origins.scimTokens],
    ["live", "unavailable", "live", "unavailable"],
  );
  assertCardsMatchOrigins(origins, ["暂无数据", null, "暂无数据", "暂无数据"]);
});


test("TestLoadErrorsHaveACollectionOwner: 失败只落在自己的集合上", () => {
  const errors = resolveLoadErrors({
    ...partialLoad,
    roles: { status: "rejected", reason: new Error("FORBIDDEN") },
    apps: { status: "fulfilled", value: [] },
  });
  assert.deepEqual(Object.keys(errors).sort(), ["roles", "scimTokens", "users"]);
  assert.equal(errors.users?.code, "USERS.LOAD_FAILED");
  assert.equal(errors.users?.message, "503");
  assert.equal(errors.roles?.message, "FORBIDDEN");
  assert.equal(errors.apps, undefined);
});

test("TestLoadErrorsKeepBackendCode: 服务端 code 透传到集合错误", () => {
  const errors = resolveLoadErrors({
    ...partialLoad,
    users: { status: "rejected", reason: { code: "FORBIDDEN", message: "no scope" } },
    scimTokens: { status: "fulfilled", value: [] },
  });
  assert.equal(errors.users?.code, "FORBIDDEN");
  assert.equal(errors.users?.message, "no scope");
  assert.equal(errors.scimTokens, undefined);
});
