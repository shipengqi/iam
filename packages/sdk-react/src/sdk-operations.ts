// 生产 adapter：把 IAMClient（@iam/sdk-js）适配成 AuthOperations。
// 本文件是 sdk-react 中唯一允许运行时 import @iam/sdk-js 的模块：passkey 分支动态 import，
// 使 node --test 加载本 adapter 验证 mfa_token 透传时不必解析 workspace 别名。
// 核心状态机不 import 本文件。

import type { IAMClient } from "@iam/sdk-js";
import { normalizeLogin } from "./challenge-normalizer.ts";
import { readErrorCode, readErrorDetails } from "./error-normalize.ts";
import type { AuthOperations, CaptchaRef, MfaVerifyResult, WebAuthnCredentialView } from "./ports.ts";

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

/**
 * client 可直接传实例，也可传解析函数：React 绑定在 provider 生命周期内保持
 * 同一个状态机实例，运行配置加载后重建的 client 通过函数按需解析。
 */
export function createSdkOperations(client: IAMClient | (() => IAMClient)): AuthOperations {
  const resolveClient = typeof client === "function" ? client : () => client;
  return {
    login: (input) => normalizeLogin(() => resolveClient().login({
      identifier: input.identifier,
      password: input.password,
      ...(input.captcha ? { captcha: captchaOf(input.captcha) } : {}),
    })),
    ssoLogin: (input) => normalizeLogin(() => resolveClient().ssoLogin({
      identifier: input.identifier,
      password: input.password,
      ...(input.captcha ? { captcha: captchaOf(input.captcha) } : {}),
    })),
    forgotPassword: async (identifier, captcha) => {
      await resolveClient().forgotPassword({
        identifier,
        ...(captcha ? { captcha } : {}),
      });
    },
    resetPassword: async (token, password) => {
      await resolveClient().resetPassword(token, password);
    },
    verifyEmail: async (token) => {
      await resolveClient().verifyEmail(token);
    },
    resendEmailVerification: async (identifier) => {
      await resolveClient().resendEmailVerification(identifier);
    },
    register: async (input) => {
      await resolveClient().register({
        ...(input.phone ? { phone: input.phone } : {}),
        ...(input.email ? { email: input.email } : {}),
        ...(input.displayName ? { display_name: input.displayName } : {}),
        password: input.password,
      });
    },
    // challengeToken 由状态机从 state.challenge 持有并传入；SDK 以 mfa_token 提交。
    // 验证码错误时后端会重签并返回 details.mfa_token，必须把它交还状态机，
    // 否则用户下一次仍用旧 token（已被 GETDEL 消费）会被判为无效挑战。
    verifyMfa: async (code, challengeToken): Promise<MfaVerifyResult> => {
      try {
        await resolveClient().verifyMfa(code, challengeToken);
        return { ok: true };
      } catch (error) {
        const details = readErrorDetails(error);
        const retryToken = details?.mfa_token;
        if (typeof retryToken === "string" && retryToken.length > 0) {
          return { ok: false, retryToken };
        }
        if (readErrorCode(error, "") === "INVALID_MFA_CHALLENGE") {
          return { ok: false }; // 5 次用尽：challenge 作废，需重新输密码。
        }
        throw error; // 系统错误继续上抛，由状态机统一映射。
      }
    },
    mfaEnroll: async (challengeToken) => {
      const enrollment = await resolveClient().enrollMfa(challengeToken);
      return {
        secret: enrollment.secret,
        ...(enrollment.provision_uri ? { provision_uri: enrollment.provision_uri } : {}),
        ...(enrollment.recovery_codes ? { recovery_codes: enrollment.recovery_codes } : {}),
      };
    },
    mfaConfirm: async (code, challengeToken) => {
      const delivered = await resolveClient().confirmMfa(code, challengeToken);
      return { ...(delivered.authorization_url ? { authorization_url: delivered.authorization_url } : {}) };
    },
    authorizeURL: () => resolveClient().authorizeURL(),
    webAuthnLoginBegin: async (identifier) => {
      const ceremony = await resolveClient().webAuthnLoginBegin(identifier);
      return { session_id: ceremony.session_id, options: ceremony.options as Record<string, unknown> };
    },
    webAuthnLoginFinish: async (sessionID, credential) => {
      await resolveClient().webAuthnLoginFinish(sessionID, credential);
    },
    webAuthnRegisterBegin: async () => {
      const ceremony = await resolveClient().webAuthnRegisterBegin();
      return { session_id: ceremony.session_id, options: ceremony.options as Record<string, unknown> };
    },
    webAuthnRegisterFinish: async (sessionID, credential) => {
      await resolveClient().webAuthnRegisterFinish(sessionID, credential);
    },
    webAuthnCredentials: async () => {
      const result = await resolveClient().webAuthnCredentials();
      return { credentials: result.credentials as WebAuthnCredentialView[] };
    },
    webAuthnDeleteCredential: async (id) => {
      await resolveClient().webAuthnDeleteCredential(id);
    },
    passkey: async (options, kind) => {
      const { createPasskey, getPasskey } = await import("@iam/sdk-js");
      return kind === "create" ? createPasskey(options) : getPasskey(options);
    },
  };
}
