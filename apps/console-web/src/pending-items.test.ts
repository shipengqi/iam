// 概览待办视图模型的契约：后端只给事实，词表、文案与跳转都在客户端派生；
// 未知类别与畸形事实不能被包装成一条看似可信的待办。

import assert from "node:assert/strict";
import { test } from "node:test";
import { t } from "./i18n/index.ts";
import { PENDING_KINDS, pendingItemsFromWire } from "./pending-items.ts";

const DELETIONS = {
  kind: PENDING_KINDS.deletionRequests,
  count: 2,
  earliest_at: "2026-12-06T09:14:29.005Z",
};

test("TestPendingWireMapsKindToLocalizedTextAndPage", () => {
  const items = pendingItemsFromWire([DELETIONS]);
  assert.equal(items.length, 1);
  assert.equal(items[0].id, PENDING_KINDS.deletionRequests);
  assert.equal(items[0].text, t("overview.pendingDeletions", { count: 2 }));
  assert.equal(items[0].action, t("overview.pendingView"));
  assert.equal(items[0].page, "users");
  assert.equal(items[0].count, 2);
  assert.equal(items[0].occurredAt, "2026-12-06T09:14:29.005Z");
});

test("TestPendingWireKeepsEveryKnownKind", () => {
  const items = pendingItemsFromWire([
    DELETIONS,
    { kind: PENDING_KINDS.unconfirmedAuthenticators, count: 1, earliest_at: "2026-12-06T10:00:00.000Z" },
  ]);
  assert.deepEqual(items.map((item) => item.id), [
    PENDING_KINDS.deletionRequests, PENDING_KINDS.unconfirmedAuthenticators,
  ]);
  assert.equal(items[1].text, t("overview.pendingAuthenticators", { count: 1 }));
});

test("TestPendingWireDropsUnknownKindAndNonPositiveCounts", () => {
  const items = pendingItemsFromWire([
    { kind: "some_future_kind", count: 4, earliest_at: "2026-12-06T09:00:00.000Z" },
    { ...DELETIONS, count: 0 },
    { ...DELETIONS, count: -1 },
    { ...DELETIONS, count: Number.NaN },
    null,
    "not-a-row",
  ]);
  assert.deepEqual(items, []);
  assert.deepEqual(pendingItemsFromWire([]), []);
  assert.deepEqual(pendingItemsFromWire(undefined), []);
});

test("TestPendingWireRejectsMalformedInstant", () => {
  assert.throws(() => pendingItemsFromWire([{ ...DELETIONS, earliest_at: "" }]));
});
