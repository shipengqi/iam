// 生产 adapter：把 IAMClient（@iam/sdk-js）适配成 AuthOperations。
// passkey 分支按需动态 import，避免测试加载本 adapter 时就触碰浏览器认证器。
// 错误形状读取复用 error-normalize.ts；核心状态机不 import 本文件。

import type { IAMClient } from "@iam/sdk-js";
import { normalizeLogin, normalizeVerification } from "./challenge-normalizer.ts";
import type { AuthOperations, CaptchaRef, WebAuthnCredentialView } from "./ports.ts";

function captchaOf(captcha?: CaptchaRef) {
  if (!captcha) return undefined;
  return {
    id: captcha.id,
    ...(captcha.text === undefined ? {} : { text: captcha.text }),
    ...(captcha.x === undefined ? {} : { x: captcha.x }),
    ...(captcha.y === undefined ? {} : { y: captcha.y }),
    // points 是点选验证码的多目标答案；漏掉会让登录链路的点击校验必然失败。
    ...(captcha.points === undefined ? {} : { points: captcha.points }),
    ...(captcha.angle === undefined ? {} : { angle: captcha.angle }),
  };
}

/**
 * client 可直接传实例，也可传解析函数：React 绑定在 provider 生命周期内保持
 * 同一个状态机实例，运行配置加载后重建的 client 通过函数按需解析。
 */
export function createSdkOperations(client: IAMClient | (() => IAMClient)): AuthOperations {
  const resolveClient = typeof client === "function" ? client : () => client;
  return {
    login: (input) => normalizeLogin(() => {
      const client = input.tenantID ? resolveClient().forTenant(input.tenantID) : resolveClient();
      return client.login({
        identifier: input.identifier,
        password: input.password,
        ...(input.captcha ? { captcha: captchaOf(input.captcha) } : {}),
      });
    }, "login"),
    ssoLogin: (input) => normalizeLogin(() => {
      const client = input.tenantID ? resolveClient().forTenant(input.tenantID) : resolveClient();
      return client.ssoLogin({
        identifier: input.identifier,
        password: input.password,
        ...(input.captcha ? { captcha: captchaOf(input.captcha) } : {}),
      });
    }, "ssoLogin"),
    forgotPassword: async (identifier, captcha) => {
      await resolveClient().forgotPassword({
        identifier,
        ...(captcha ? { captcha: captchaOf(captcha) } : {}),
      });
    },
    resetPassword: async (token, password) => {
      await resolveClient().resetPassword(token, password);
    },
    verifyEmail: async (token) => {
      await resolveClient().verifyEmail(token);
    },
    resendEmailVerification: async (identifier, captcha) => {
      await resolveClient().resendEmailVerification({
        identifier,
        ...(captcha ? { captcha: captchaOf(captcha) } : {}),
      });
    },
    register: async (input) => {
      await resolveClient().register({
        ...(input.phone ? { phone: input.phone } : {}),
        ...(input.email ? { email: input.email } : {}),
        ...(input.displayName ? { display_name: input.displayName } : {}),
        password: input.password,
        ...(input.captcha ? { captcha: captchaOf(input.captcha) } : {}),
      });
    },
    // 状态机交出它持有的归一化挑战；adapter 只取 token 提交，并让归一化器
    // 把「续试 / 恢复码受限重绑 / 挑战作废 / 系统错误」四种结果收敛成一个 port。
    verifyMfa: (code, challenge) => normalizeVerification(
      () => resolveClient().verifyMfa(code, challenge.token),
      challenge,
    ),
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
