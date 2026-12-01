// 登录交付归一化：纯函数，零运行时 import（仅 import type），node --test 可直接跑。
// 服务端 C2 契约的三种"尚未完成认证"机器码都带同一个 mfa_token 字段；
// 只有 purpose 决定后续动作（验证已有因子 / 受限绑定或恢复重绑）。

import { readErrorCode, readErrorDetails } from "./error-normalize.ts";
import type { ChallengeOrVoid } from "./ports.ts";

const CHALLENGE_CODES = new Set(["NEEDS_MFA", "MFA_ENROLLMENT_REQUIRED", "MFA_RECOVERY_REQUIRED"]);

function factorsOf(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

/** 从 resolve 结果或 error.details 包装中读取挑战；只认 mfa_token。 */
export function readChallenge(value: unknown): ChallengeOrVoid {
  if (!value || typeof value !== "object") return undefined;
  const record = value as Record<string, unknown>;
  const raw = record.needs_mfa ?? record.needsMfa;
  if (!raw || typeof raw !== "object") return undefined;
  const challenge = raw as Record<string, unknown>;
  const token = challenge.mfa_token;
  if (typeof token !== "string" || token.length === 0) return undefined;
  const needsMfa: { token: string; expiresAt?: number; purpose?: "login" | "enroll"; availableFactors?: string[] } = { token };
  if (challenge.purpose === "enroll") needsMfa.purpose = "enroll";
  if (Array.isArray(challenge.available_factors)) needsMfa.availableFactors = factorsOf(challenge.available_factors);
  if (typeof challenge.expiresAt === "number") needsMfa.expiresAt = challenge.expiresAt;
  // SSO 关闭时 login 成功响应携带一次性授权 URL，状态机必须沿用，不能另造 PKCE。
  const authorizationURL = typeof record.authorization_url === "string" ? record.authorization_url : undefined;
  return { needsMfa, ...(authorizationURL ? { authorizationURL } : {}) };
}

/** 旧别名 AUTH_NEEDS_MFA 不再识别；保留此导出供既有断言使用。 */
export function errorCode(error: unknown): string {
  return readErrorCode(error, "") === "NEEDS_MFA" ? "NEEDS_MFA" : "";
}

export function errorDetails(error: unknown): Record<string, unknown> | null {
  return readErrorDetails(error);
}

/** 三种挑战码归一为 ChallengeOrVoid；其它错误原样上抛。 */
export async function normalizeLogin(call: () => Promise<unknown>): Promise<ChallengeOrVoid> {
  try {
    const resolved = await call();
    const challenge = readChallenge(resolved);
    // SSO 关闭时没有 MFA 挑战，但仍需把服务端的一次性授权 URL 交给状态机。
    if (resolved && typeof resolved === "object") {
      const url = (resolved as Record<string, unknown>).authorization_url;
      if (typeof url === "string" && url) {
        return { ...(challenge ?? {}), authorizationURL: url } as ChallengeOrVoid;
      }
    }
    return challenge;
  } catch (error) {
    const code = readErrorCode(error, "");
    if (!CHALLENGE_CODES.has(code)) throw error;
    const details = readErrorDetails(error) ?? {};
    // 首登绑定/恢复重绑必须显式标 enroll；普通因子挑战保持旧形状（默认 login）。
    const withPurpose = code === "NEEDS_MFA" ? details : { ...details, purpose: "enroll" };
    const normalized = readChallenge({ needs_mfa: withPurpose });
    // 机器码声称需要挑战但缺少 mfa_token：不吞掉错误，原样上抛让页面显示失败。
    if (!normalized) throw error;
    return normalized;
  }
}
