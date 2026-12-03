// i18n 契约：状态机可能传给 AuthEffects.t 的每个 key 都必须存在于两种语言的字典。
// 运行：pnpm --filter @iam/pages-web test

import assert from "node:assert/strict";
import { test } from "node:test";
import { AUTH_MESSAGE_KEYS } from "../../../../../packages/sdk-react/src/auth-transaction.ts";
import { sharedZhCN } from "../../../../../packages/ui/src/messages.ts";
import { enUS, zhCN } from "../../i18n/messages.ts";

test("TestEveryModuleMessageKeyExistsInDictionary", () => {
  for (const key of AUTH_MESSAGE_KEYS) {
    assert.ok(key in zhCN, `zhCN 缺少 module 使用的 key: ${key}`);
    assert.ok(key in enUS, `enUS 缺少 module 使用的 key: ${key}`);
  }
});

test("TestModuleKeysUseDictionaryNamespace", () => {
  for (const key of AUTH_MESSAGE_KEYS) {
    assert.ok(!key.startsWith("auth."), `module key 不应带 auth. 前缀: ${key}`);
  }
});

// 共享视图文案由 @iam/ui 单点维护；宿主字典必须完整覆盖，否则注入翻译时会出现空文案。
test("TestHostDictionariesCoverSharedViewKeys", () => {
  for (const key of Object.keys(sharedZhCN)) {
    assert.ok(key in zhCN, `zhCN 缺少共享视图 key: ${key}`);
    assert.ok(key in enUS, `enUS 缺少共享视图 key: ${key}`);
  }
});
