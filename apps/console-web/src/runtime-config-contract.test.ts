// G: both frontends must use the same deploycontract-owned /config.json reader.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const BEGIN = "// BEGIN deploycontract-generated";
const END = "// END deploycontract-generated";

function generatedBlock(path: string): string {
  const text = readFileSync(new URL(path, import.meta.url), "utf8");
  const start = text.indexOf(BEGIN);
  const stop = text.indexOf(END, start);
  assert.ok(start >= 0 && stop > start, `${path} missing generated reader block`);
  // 生成块内容按 Unix 换行比对：Windows 检出会转成 CRLF，不应改变语义。
  return text.slice(start + BEGIN.length, stop).trim().replace(/\r\n/g, "\n");
}

test("TestConsoleRuntimeConfigSharesParserWithPages", () => {
  const consoleBlock = generatedBlock("./runtime-config.ts");
  const pagesBlock = generatedBlock("../../pages-web/src/runtime-config.ts");
  assert.equal(consoleBlock, pagesBlock);
  assert.ok(/export async function readRuntimeConfig/.test(consoleBlock));
  assert.ok(/export function stringField/.test(consoleBlock));
});
