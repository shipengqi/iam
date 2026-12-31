// 登录/验证交付归一化：纯函数，不依赖 DOM / React；错误形状读取复用 error-normalize。
// 服务端 C2 契约的三种"尚未完成认证"机器码都带同一个 mfa_token 字段；
// purpose 决定后续动作（验证已有因子 / 受限绑定或恢复重绑），由服务端权威给出。
// 相对有效期 expires_in 只由服务端执行，客户端 interface 不保留副本。

import { readIAMError } from "@iam/sdk-js";
import type { LoginOutcome, MfaChallenge, MfaVerifyResult } from "./ports.ts";

function readErrorCode(error: unknown, fallback = "AUTH_FAILED"): string {
  return readIAMError(error, fallback, fallback).code;
}

function readErrorDetails(error: unknown): Record<string, unknown> | null {
  const details = readIAMError(error, "AUTH_FAILED", "").details;
  return details && typeof details === "object" ? details as Record<string, unknown> : null;
}

type Origin = MfaChallenge["origin"];

const CHALLENGE_CODES = new Set(["NEEDS_MFA", "MFA_ENROLLMENT_REQUIRED", "MFA_RECOVERY_REQUIRED"]);
const RESTRICTED_CODES = new Set(["MFA_ENROLLMENT_REQUIRED", "MFA_RECOVERY_REQUIRED"]);

function factorsOf(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

/**
 * 唯一 wire → MfaChallenge 读取器：只认 mfa_token，忽略 expires_in/expires_at
 * 与旧别名；restricted purpose 在一次受限事务内持续有效，续试令牌不得把它降级。
 */
export function readChallenge(value: unknown, origin: Origin, base?: MfaChallenge): MfaChallenge | null {
  if (!value || typeof value !== "object") return null;
  const record = value as Record<string, unknown>;
  const raw = record.needs_mfa ?? record.needsMfa;
  if (!raw || typeof raw !== "object") return null;
  const challenge = raw as Record<string, unknown>;
  const token = challenge.mfa_token;
  if (typeof token !== "string" || token.length === 0) return null;
  const restricted = challenge.purpose === "enroll" || base?.purpose === "enroll";
  return {
    token,
    origin,
    purpose: restricted ? "enroll" : "login",
    availableFactors: Array.isArray(challenge.available_factors)
      ? factorsOf(challenge.available_factors)
      : base?.availableFactors ?? [],
  };
}

function authorizationURLOf(value: unknown): string | undefined {
  if (!value || typeof value !== "object") return undefined;
  const url = (value as Record<string, unknown>).authorization_url;
  return typeof url === "string" && url ? url : undefined;
}

/** 三种挑战码归一为 LoginOutcome；其它错误原样上抛。 */
export async function normalizeLogin(call: () => Promise<unknown>, origin: Origin): Promise<LoginOutcome> {
  try {
    const resolved = await call();
    const challenge = readChallenge(resolved, origin);
    // SSO 关闭时 login 成功响应携带一次性授权 URL，状态机必须沿用，不能另造 PKCE。
    const authorizationURL = authorizationURLOf(resolved);
    return { challenge, ...(authorizationURL ? { authorizationURL } : {}) };
  } catch (error) {
    const code = readErrorCode(error, "");
    if (!CHALLENGE_CODES.has(code)) throw error;
    const details = readErrorDetails(error) ?? {};
    // 首登绑定/恢复重绑必须显式标 enroll；普通因子挑战保持旧形状（默认 login）。
    const payload = RESTRICTED_CODES.has(code) ? { ...details, purpose: "enroll" } : details;
    const challenge = readChallenge({ needs_mfa: payload }, origin);
    // 机器码声称需要挑战但缺少 mfa_token：不吞掉错误，原样上抛让页面显示失败。
    if (!challenge) throw error;
    return { challenge };
  }
}

/**
 * 验证结果归一：恢复码被服务端接受时返回 MFA_RECOVERY_REQUIRED + 新的受限挑战，
 * 这里把它变成 purpose=enroll 的 MfaChallenge；普通输错只换新 token。
 * 因子种类由服务端 VerifyFactor 判定，客户端声明的 recovery 标记不参与。
 */
export async function normalizeVerification(
  call: () => Promise<unknown>,
  challenge: MfaChallenge,
): Promise<MfaVerifyResult> {
  try {
    const resolved = await call();
    const authorizationURL = authorizationURLOf(resolved);
    return { ok: true, ...(authorizationURL ? { authorizationURL } : {}) };
  } catch (error) {
    const code = readErrorCode(error, "");
    const details = readErrorDetails(error) ?? {};
    if (RESTRICTED_CODES.has(code)) {
      const next = readChallenge({ needs_mfa: { ...details, purpose: "enroll" } }, challenge.origin, challenge);
      if (!next) throw error;
      return { ok: false, challenge: next, code };
    }
    if (typeof details.mfa_token === "string" && details.mfa_token.length > 0) {
      const next = readChallenge({ needs_mfa: details }, challenge.origin, challenge);
      if (!next) throw error;
      return { ok: false, challenge: next, code };
    }
    if (code === "INVALID_MFA_CHALLENGE") return { ok: false, code };
    throw error; // 系统错误继续上抛，由状态机统一映射。
  }
}
