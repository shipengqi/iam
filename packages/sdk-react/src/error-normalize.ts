// 错误归一化：集中读取抛出物的 code / details / message。
// 只做只读嗅探，不依赖 IAMError 类型本身（sdk-js 的 IAMError 在运行时是普通对象）。
// 这是 sdk-react 内唯一的 IAMError 字段读取点，状态机与挑战归一化都走这里。

/** 读取机器码；未提供非空字符串 code 时回退到 fallback。 */
export function readErrorCode(error: unknown, fallback = "AUTH_FAILED"): string {
  if (error !== null && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string" && code.length > 0) return code;
  }
  return fallback;
}

/** 读取 IAMError.details；非对象一律视为无 details。 */
export function readErrorDetails(error: unknown): Record<string, unknown> | null {
  if (error === null || typeof error !== "object" || !("details" in error)) return null;
  const details = (error as { details?: unknown }).details;
  return details && typeof details === "object" ? (details as Record<string, unknown>) : null;
}

/** 读取可读文案：Error 实例优先，其次对象上的 message，最后回退。 */
export function readErrorMessage(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message) return error.message;
  if (error !== null && typeof error === "object" && "message" in error) {
    const message = (error as { message?: unknown }).message;
    if (typeof message === "string" && message) return message;
  }
  return fallback;
}
