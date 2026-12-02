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

export function createSdkOperations(client: IAMClient): AuthOperations {
  return {
    login: (input) => normalizeLogin(() => client.login({
      identifier: input.identifier,
      password: input.password,
      ...(input.captcha ? { captcha: captchaOf(input.captcha) } : {}),
    })),
    ssoLogin: (input) => normalizeLogin(() => client.ssoLogin({
      identifier: input.identifier,
      password: input.password,
      ...(input.captcha ? { captcha: captchaOf(input.captcha) } : {}),
    })),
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
    // challengeToken 由状态机从 state.challenge 持有并传入；SDK 以 mfa_token 提交。
    // 验证码错误时后端会重签并返回 details.mfa_token，必须把它交还状态机，
    // 否则用户下一次仍用旧 token（已被 GETDEL 消费）会被判为无效挑战。
    verifyMfa: async (code, challengeToken): Promise<MfaVerifyResult> => {
      try {
        await client.verifyMfa(code, challengeToken);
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
      const enrollment = await client.enrollMfa(challengeToken);
      return {
        secret: enrollment.secret,
        ...(enrollment.provision_uri ? { provision_uri: enrollment.provision_uri } : {}),
        ...(enrollment.recovery_codes ? { recovery_codes: enrollment.recovery_codes } : {}),
      };
    },
    mfaConfirm: async (code, challengeToken) => {
      const delivered = await client.confirmMfa(code, challengeToken);
      return { ...(delivered.authorization_url ? { authorization_url: delivered.authorization_url } : {}) };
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
    passkey: async (options, kind) => {
      const { createPasskey, getPasskey } = await import("@iam/sdk-js");
      return kind === "create" ? createPasskey(options) : getPasskey(options);
    },
  };
}
