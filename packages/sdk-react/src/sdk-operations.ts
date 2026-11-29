// 生产 adapter：把 IAMClient（@iam/sdk-js）适配成 AuthOperations。
// 本文件是 sdk-react 中唯一允许运行时 import @iam/sdk-js 的模块。
// 核心状态机不 import 本文件，node --test 不会解析 workspace 别名。

import { createPasskey, getPasskey } from "@iam/sdk-js";
import type { IAMClient } from "@iam/sdk-js";
import type { AuthOperations, CaptchaRef, ChallengeOrVoid, PasskeyCeremony, WebAuthnCredentialView } from "./ports.ts";

/**
 * TODO(needs_mfa 后端协议待确认)：
 * HANDOFF.md:142 记录前端跳转待接入，但 AuthUsecase.Login / ssoLogin 的挑战态 issuance
 * 与 verifyMfa 是否接受 challenge_token 尚未在后端代码中确认。
 * 这里只归一化「resolve 返回 needs_mfa」与「IAMError{code:NEEDS_MFA, details}」两种已假设形态，
 * 不臆造第三种协议字段；若后端最终选择第三种，只改本 adapter，状态机不动。
 */
function readChallenge(value: unknown): ChallengeOrVoid {
  if (!value || typeof value !== "object") return undefined;
  const record = value as Record<string, unknown>;
  const raw = record.needs_mfa ?? record.needsMfa;
  if (!raw || typeof raw !== "object") return undefined;
  const challenge = raw as Record<string, unknown>;
  const token = challenge.challenge_token ?? challenge.token ?? challenge.challengeToken;
  if (typeof token !== "string" || token.length === 0) return undefined;
  const expires = challenge.expires_at ?? challenge.expiresAt;
  return {
    needsMfa: {
      token,
      ...(typeof expires === "number" ? { expiresAt: expires } : {}),
    },
  };
}

function errorCode(error: unknown): string {
  if (error !== null && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string") return code;
  }
  return "";
}

function errorDetails(error: unknown): Record<string, unknown> | null {
  if (error === null || typeof error !== "object" || !("details" in error)) return null;
  const details = (error as { details?: unknown }).details;
  return details && typeof details === "object" ? (details as Record<string, unknown>) : null;
}

/** 两态归一：resolve 出 needs_mfa 或 reject 出 NEEDS_MFA 都变成 ChallengeOrVoid。 */
async function normalizeLogin(call: () => Promise<unknown>): Promise<ChallengeOrVoid> {
  try {
    return readChallenge(await call());
  } catch (error) {
    const code = errorCode(error);
    // TODO(needs_mfa 后端协议待确认)：details.challenge_token 只是对已假设协议形态的读取，
    // 不代表后端已确认会这样签发；字段最终名称以 AuthUsecase.Login 实现为准。
    if (code === "NEEDS_MFA" || code === "AUTH_NEEDS_MFA") {
      const details = errorDetails(error);
      const fromDetails = readChallenge({ needs_mfa: details });
      if (fromDetails) return fromDetails;
    }
    throw error;
  }
}

function captchaOf(captcha?: CaptchaRef) {
  if (!captcha) return undefined;
  return {
    id: captcha.id,
    mode: captcha.mode,
    ...(captcha.text === undefined ? {} : { text: captcha.text }),
    ...(captcha.x === undefined ? {} : { x: captcha.x }),
    ...(captcha.y === undefined ? {} : { y: captcha.y }),
  };
}

export function createSdkOperations(client: IAMClient): AuthOperations {
  return {
    login: (input) => normalizeLogin(() => client.login({
      identifier: input.identifier,
      password: input.password,
      ...(input.captcha ? { captcha: captchaOf(input.captcha) } : {}),
    })),
    ssoLogin: (input) => normalizeLogin(() => client.ssoLogin(input)),
    forgotPassword: async (identifier) => {
      await client.forgotPassword(identifier);
    },
    resetPassword: async (token, password) => {
      await client.resetPassword(token, password);
    },
    register: async (input) => {
      await client.register({
        ...(input.phone ? { phone: input.phone } : {}),
        ...(input.email ? { email: input.email } : {}),
        ...(input.displayName ? { display_name: input.displayName } : {}),
        password: input.password,
      });
    },
    // TODO(needs_mfa 后端协议待确认)：challengeToken 已由状态机从 state.challenge 传入，
    // 但 IAMClient.verifyMfa 目前既不接收 challenge_token，也不区分恢复码（第二参数是 recovery 且被忽略）。
    // 在 AuthUsecase.VerifyMfa 的最终协议落地前，这里不臆造请求字段，只按现有 SDK 形态提交 code；
    // 协议确认后只需在本 adapter 增加一次带 challenge_token 的 sdk-js 调用，状态机不动。
    verifyMfa: async (code, _challengeToken) => {
      await client.verifyMfa(code);
    },
    authorizeURL: () => client.authorizeURL(),
    webAuthnLoginBegin: async (identifier) => {
      const ceremony = await client.webAuthnLoginBegin(identifier);
      return { session_id: ceremony.session_id, options: ceremony.options as Record<string, unknown> };
    },
    webAuthnLoginFinish: async (sessionID, credential) => {
      await client.webAuthnLoginFinish(sessionID, credential);
    },
    webAuthnRegisterBegin: async () => {
      const ceremony = await client.webAuthnRegisterBegin();
      return { session_id: ceremony.session_id, options: ceremony.options as Record<string, unknown> };
    },
    webAuthnRegisterFinish: async (sessionID, credential) => {
      await client.webAuthnRegisterFinish(sessionID, credential);
    },
    webAuthnCredentials: async () => {
      const result = await client.webAuthnCredentials();
      return { credentials: result.credentials as WebAuthnCredentialView[] };
    },
    webAuthnDeleteCredential: async (id) => {
      await client.webAuthnDeleteCredential(id);
    },
    passkey: async (options, kind?: PasskeyCeremony) => {
      const ceremony: PasskeyCeremony = kind ?? ("allowCredentials" in options ? "get" : "create");
      return ceremony === "create" ? createPasskey(options) : getPasskey(options);
    },
  };
}

const _sdkAdapter: (client: IAMClient) => AuthOperations = createSdkOperations;
void _sdkAdapter;
