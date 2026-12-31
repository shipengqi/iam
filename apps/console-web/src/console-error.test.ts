// 错误 seam 的测试：IAMError 的 code/details 必须穿过存储层到达页面。

import assert from "node:assert/strict";
import { test } from "node:test";
import { IAMError } from "@iam/sdk-js";
import { authenticationErrorKey, describeConsoleError, toConsoleError } from "./console-error.ts";
import { hostedPageURL, authorizationCallbackFailure } from "@iam/sdk-js";

test("IAMError keeps code, message and details", () => {
  const details = { field: "status" };
  const normalized = toConsoleError(new IAMError("没有权限", "FORBIDDEN", details));
  assert.equal(normalized.code, "FORBIDDEN");
  assert.equal(normalized.message, "没有权限");
  assert.deepEqual(normalized.details, details);
});

test("a plain coded error keeps its code", () => {
  const normalized = toConsoleError({ code: "VALIDATION_ERROR", message: "参数不合法" });
  assert.equal(normalized.code, "VALIDATION_ERROR");
  assert.equal(normalized.message, "参数不合法");
});

test("unknown errors use the caller's fallback code", () => {
  const normalized = toConsoleError(new Error("boom"), "USER_CREATE.FAILED");
  assert.equal(normalized.code, "USER_CREATE.FAILED");
  assert.equal(normalized.message, "boom");

  const empty = toConsoleError(null);
  assert.equal(empty.code, "UNKNOWN");
  assert.equal(empty.message, "操作失败，请重试");
});

test("pages branch on the error code, not only the message", () => {
  const forbidden = toConsoleError(new IAMError("denied", "FORBIDDEN"));
  assert.ok(/授权范围不足/.test(describeConsoleError(forbidden)));
  const unavailable = toConsoleError(new IAMError("down", "STATE_UNAVAILABLE"));
  assert.ok(/暂时不可用/.test(describeConsoleError(unavailable)));
  const validation = toConsoleError(new IAMError("字段错误", "VALIDATION_ERROR"));
  assert.equal(describeConsoleError(validation), "字段错误");
});

test("organization depth limit shows an actionable message with the server limit", () => {
  const withLimit = toConsoleError(new IAMError("org depth limit exceeded", "ORG_DEPTH_LIMIT", { max: 5 }));
  assert.equal(
    describeConsoleError(withLimit),
    "组织层级最多支持 5 层，请选择层级更浅的上级组织后重试。",
  );

  const withoutDetails = toConsoleError(new IAMError("org depth limit exceeded", "ORG_DEPTH_LIMIT"));
  assert.equal(
    describeConsoleError(withoutDetails),
    "组织层级已达上限，请选择层级更浅的上级组织后重试。",
  );
});

test("hosted-page errors reach the UI as SDK details, without intermediate error types", () => {
  let failure: unknown;
  try { hostedPageURL({ loginBase: "https://pages.example.com", tenantID: "t1" }, "/login"); }
  catch (error) { failure = error; }
  assert.ok(failure instanceof IAMError);
  assert.equal(authenticationErrorKey(failure), "error.loginBasePlaceholder");
});

test("callback descriptions never become authentication UI messages", () => {
  for (const [error, key] of [
    ["access_denied", "error.authorizationDenied"],
    ["server_error", "error.authorizationUnavailable"],
    ["custom_upstream_failure", "error.authorizationFailed"],
  ]) {
    const failure = authorizationCallbackFailure({ kind: "error", error, description: "private upstream detail" });
    assert.equal(authenticationErrorKey(failure), key);
  }
});
