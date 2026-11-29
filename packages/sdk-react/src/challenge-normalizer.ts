// needs_mfa 协议归一化：纯函数，零运行时 import（仅 import type），node --test 可直接跑。
// 唯一字段名 mfa_token；expires_in 是相对秒数，服务端权威 TTL 300s，adapter 不换算、不倒计时。
// 状态机 auth-transaction.ts 不 import 本文件：归一化只在 SdkAuthOperations 完成。

import type { ChallengeOrVoid } from "./ports.ts";

/** 从 resolve 结果或 error.details 包装中读取挑战；只认 mfa_token。 */
export function readChallenge(value: unknown): ChallengeOrVoid {
  if (!value || typeof value !== "object") return undefined;
  const record = value as Record<string, unknown>;
  const raw = record.needs_mfa ?? record.needsMfa;
  if (!raw || typeof raw !== "object") return undefined;
  const challenge = raw as Record<string, unknown>;
  const token = challenge.mfa_token;
  if (typeof token !== "string" || token.length === 0) return undefined;
  return { needsMfa: { token } };
}

/** 唯一认可的机器码：NEEDS_MFA。旧别名 AUTH_NEEDS_MFA 不再识别。 */
export function errorCode(error: unknown): string {
  if (error !== null && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (code === "NEEDS_MFA") return "NEEDS_MFA";
  }
  return "";
}

/** 通用 details 读取；非对象一律视为无 details。 */
export function errorDetails(error: unknown): Record<string, unknown> | null {
  if (error === null || typeof error !== "object" || !("details" in error)) return null;
  const details = (error as { details?: unknown }).details;
  return details && typeof details === "object" ? (details as Record<string, unknown>) : null;
}

/** 两态归一：resolve 出 needs_mfa 或 reject 出 IAMError(NEEDS_MFA, details) 都变成 ChallengeOrVoid。 */
export async function normalizeLogin(call: () => Promise<unknown>): Promise<ChallengeOrVoid> {
  try {
    return readChallenge(await call());
  } catch (error) {
    if (errorCode(error) === "NEEDS_MFA") {
      const details = errorDetails(error);
      const fromDetails = readChallenge({ needs_mfa: details });
      if (fromDetails) return fromDetails;
    }
    throw error;
  }
}
