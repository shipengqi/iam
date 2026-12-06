// 统一 loading 的注册表契约：写请求按意图/目标登记，读取按集合计数，早到的结束不误清后到的加载。

import assert from "node:assert/strict";
import { test } from "node:test";
import type { WriteSpec } from "./write-ports.ts";
import { beginWrite, clearWritePending, endWrite, isWritePending } from "./write-pending.ts";
import {
  beginCollectionLoading, clearCollectionLoading, endCollectionLoading, isCollectionLoading,
} from "./collection-loading.ts";

function deleteOrg(id: string): WriteSpec {
  return { intent: "ORG_DELETE", label: "删除组织", params: { id }, refresh: "server", localOnly: false };
}

test("写请求按意图、目标与全局三个维度登记，结束后全部释放", () => {
  clearWritePending();
  const spec = deleteOrg("org-1");
  beginWrite(spec);
  assert.equal(isWritePending("ORG_DELETE"), true);
  assert.equal(isWritePending(undefined, "org-1"), true);
  assert.equal(isWritePending("ORG_DELETE", "org-1"), true);
  assert.equal(isWritePending(), true);
  assert.equal(isWritePending("USER_DELETE"), false);

  endWrite(spec);
  assert.equal(isWritePending("ORG_DELETE"), false);
  assert.equal(isWritePending(undefined, "org-1"), false);
  assert.equal(isWritePending(), false);
});

test("同一目标的并发写请求用计数合并，最后一个结束才释放", () => {
  clearWritePending();
  const first = deleteOrg("org-2");
  const second = deleteOrg("org-2");
  beginWrite(first);
  beginWrite(second);
  endWrite(first);
  assert.equal(isWritePending("ORG_DELETE", "org-2"), true);
  endWrite(second);
  assert.equal(isWritePending("ORG_DELETE", "org-2"), false);
});

test("集合加载按集合计数，早到的结束不误清后到的加载", () => {
  clearCollectionLoading();
  beginCollectionLoading(["users", "orgs"]);
  beginCollectionLoading(["users"]);
  endCollectionLoading(["users"]);
  assert.equal(isCollectionLoading("users"), true);
  assert.equal(isCollectionLoading("orgs"), true);
  endCollectionLoading(["users"]);
  assert.equal(isCollectionLoading("users"), false);
  assert.equal(isCollectionLoading("orgs"), true);
  clearCollectionLoading();
  assert.equal(isCollectionLoading("orgs"), false);
});
