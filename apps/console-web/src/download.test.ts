// 下载 seam 的表驱动测试：只覆盖纯函数（文件名解析），DOM 下载由 e2e 覆盖。
import assert from "node:assert/strict";
import { test } from "node:test";
import { attachmentFilename } from "./download.ts";

test("attachmentFilename: 读取普通 filename", () => {
  assert.equal(attachmentFilename('attachment; filename="audit-logs.csv"'), "audit-logs.csv");
  assert.equal(attachmentFilename("attachment; filename=audit-logs.csv"), "audit-logs.csv");
});

test("attachmentFilename: 优先 RFC 5987 filename* 并解码", () => {
  assert.equal(
    attachmentFilename("attachment; filename=\"a.csv\"; filename*=UTF-8''%E5%AE%A1%E8%AE%A1.csv"),
    "审计.csv",
  );
});

test("attachmentFilename: 只保留 basename，剥离路径前缀", () => {
  assert.equal(attachmentFilename('attachment; filename="../../etc/passwd"'), "passwd");
  assert.equal(attachmentFilename('attachment; filename="C:\\\\tmp\\\\a.csv"'), "a.csv");
});

test("attachmentFilename: 缺失或空值返回 null，由调用方给默认名", () => {
  assert.equal(attachmentFilename(null), null);
  assert.equal(attachmentFilename("attachment"), null);
  assert.equal(attachmentFilename('attachment; filename=""'), null);
});
