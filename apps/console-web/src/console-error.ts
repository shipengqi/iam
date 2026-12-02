// 控制台错误 seam：加载路径与写路径共用同一份语义，
// 页面拿到的是 {code, message} 而不是被拍平的字符串。

import { IAMError } from "@iam/sdk-js";

export interface ConsoleError {
  message: string;
  code: string;
  details?: unknown;
}

const FALLBACK_MESSAGE = "操作失败，请重试";

export function toConsoleError(error: unknown, fallbackCode = "UNKNOWN"): ConsoleError {
  if (error instanceof IAMError) {
    return { message: error.message, code: error.code, details: error.details };
  }
  if (error !== null && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string" && code.length > 0) {
      return { message: messageOf(error), code };
    }
  }
  return { message: messageOf(error), code: fallbackCode };
}

function messageOf(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  if (error !== null && typeof error === "object" && "message" in error) {
    const message = (error as { message?: unknown }).message;
    if (typeof message === "string" && message) return message;
  }
  return FALLBACK_MESSAGE;
}
