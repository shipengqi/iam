// 错误读取的唯一嗅探逻辑在 sdk-js 的 readIAMError；这里只做形状适配，
// 让状态机与挑战归一化继续用各自熟悉的返回值。

import { readIAMError } from "@iam/sdk-js";

export function readErrorCode(error: unknown, fallback = "AUTH_FAILED"): string {
  return readIAMError(error, fallback, fallback).code;
}

export function readErrorDetails(error: unknown): Record<string, unknown> | null {
  const details = readIAMError(error, "AUTH_FAILED", "").details;
  return details && typeof details === "object" ? details as Record<string, unknown> : null;
}

export function readErrorMessage(error: unknown, fallback: string): string {
  return readIAMError(error, "AUTH_FAILED", fallback).message;
}
