// C4 核心：框架无关的认证提交状态机。
// 不变量：validate 在 module 内且失败零 IO；needs_mfa 挑战由 module 持有；
// PKCE 授权跳转只在一处；busy 在 finally 清；IAMError.code 原样保留。
// 约束：运行时依赖只有错误形状读取与失败投影（auth-failure / messages），Node 22 可直接 node --test。

import { failureKeyOf } from "./auth-failure.ts";
import { readErrorCode } from "./error-normalize.ts";
import { MESSAGE_KEYS, type MessageKey } from "./messages.ts";

export { AUTH_MESSAGE_KEYS } from "./messages.ts";
import type {
  AuthEffects,
  AuthFailure,
  AuthIntent,
  AuthOperations,
  AuthResult,
  AuthState,
  AuthTransaction,
  ChallengeOrVoid,
  MfaChallenge,
  MfaVerifyResult,
  SuccessScreen,
} from "./ports.ts";

export type {
  AuthEffects,
  AuthFailure,
  AuthIntent,
  AuthOperations,
  AuthResult,
  AuthState,
  AuthTransaction,
  CaptchaRef,
  ChallengeOrVoid,
  Destination,
  MfaChallenge,
  MfaEnrollmentView,
  PasskeyCeremony,
  SuccessScreen,
  WebAuthnCredentialView,
} from "./ports.ts";

interface ValidationFailure {
  code: string;
  key: MessageKey;
}

/**
 * 前置校验：校验失败时 submit 直接返回，不触碰任何 AuthOperations。
 * 覆盖原 Reset 页的 confirm 校验、MFA code、login 凭据与 Passkey 登录标识。
 * 只产出安全文案 key；渲染期翻译由宿主完成，module 不保存任何可读文本。
 */
function validate(intent: AuthIntent): ValidationFailure | null {
  switch (intent.kind) {
    case "login":
      if (!intent.identifier.trim() || !intent.password) {
        return { code: "VALIDATION_CREDENTIALS_REQUIRED", key: MESSAGE_KEYS.loginRequired };
      }
      return null;
    case "forgotPassword":
      if (!intent.identifier.trim()) {
        return { code: "VALIDATION_IDENTIFIER_REQUIRED", key: MESSAGE_KEYS.identifierRequired };
      }
      return null;
    case "register":
      // 注册没有单一 identifier 字段：手机号/邮箱至少填一项，且密码非空。
      // 复用已有的校验专用 key，避免空表单直接打到服务端再显示「注册失败」。
      if (!(intent.phone ?? "").trim() && !(intent.email ?? "").trim()) {
        return { code: "VALIDATION_IDENTIFIER_REQUIRED", key: MESSAGE_KEYS.identifierRequired };
      }
      if (!intent.password) {
        return { code: "VALIDATION_PASSWORD_REQUIRED", key: MESSAGE_KEYS.resetPasswordRequired };
      }
      return null;
    case "verifyEmail":
      if (!intent.token.trim()) {
        return { code: "VALIDATION_TOKEN_MISSING", key: MESSAGE_KEYS.verifyTokenMissing };
      }
      return null;
    case "resendVerification":
      if (!intent.identifier.trim()) {
        return { code: "VALIDATION_IDENTIFIER_REQUIRED", key: MESSAGE_KEYS.identifierRequired };
      }
      return null;
    case "resetPassword":
      if (!intent.token.trim()) {
        return { code: "VALIDATION_TOKEN_MISSING", key: MESSAGE_KEYS.resetTokenMissing };
      }
      if (!intent.password || !intent.confirm) {
        return { code: "VALIDATION_PASSWORD_REQUIRED", key: MESSAGE_KEYS.resetPasswordRequired };
      }
      if (intent.password !== intent.confirm) {
        return { code: "VALIDATION_MISMATCH", key: MESSAGE_KEYS.resetMismatch };
      }
      return null;
    case "mfa":
    case "mfaConfirm":
      if (!intent.code.trim()) {
        return { code: "VALIDATION_CODE_REQUIRED", key: MESSAGE_KEYS.mfaCodeRequired };
      }
      return null;
    case "mfaEnroll":
      return null;
    case "passkeyLogin":
      if (!intent.identifier.trim()) {
        return { code: "VALIDATION_IDENTIFIER_REQUIRED", key: MESSAGE_KEYS.identifierRequired };
      }
      return null;
    default:
      return null;
  }
}

function failed(error: AuthFailure): AuthResult {
  return { status: "failed", error };
}

function okScreen(screen: Exclude<SuccessScreen, null>): AuthResult {
  return { status: "success", destination: { type: "screen", screen } };
}

/** 生产与测试共用的状态机工厂。 */
export function createAuthTransaction(ops: AuthOperations, effects: AuthEffects): AuthTransaction {
  const state: AuthState = {
    busy: false,
    error: null,
    challenge: null,
    credentials: [],
    screen: null,
    authorizationURL: null,
    enrollment: null,
  };

  function challengeOf(result: ChallengeOrVoid, origin: MfaChallenge["origin"]): MfaChallenge | null {
    if (result && typeof result === "object" && result.needsMfa) {
      return {
        token: result.needsMfa.token,
        ...(result.needsMfa.expiresAt === undefined ? {} : { expiresAt: result.needsMfa.expiresAt }),
        origin,
        purpose: result.needsMfa.purpose ?? "login",
        availableFactors: result.needsMfa.availableFactors ?? [],
      };
    }
    return null;
  }

  /** 受限绑定/确认必须在服务端签发的挑战上执行，不能凭页面输入猜 token。 */
  function challengeToken(): string | null {
    return state.challenge?.token ?? null;
  }

  /** PKCE 跳转时机集中在此：authorizeURL 生成后立刻 assign，仅一次。 */
  async function authorize(): Promise<AuthResult> {
    // SSO 关闭时 login/confirm 已返回与授权事务绑定的 URL；必须沿用，
    // 否则本地重新生成 PKCE 会与服务端一次性事务参数不一致。
    const url = state.authorizationURL ?? await ops.authorizeURL();
    state.authorizationURL = null;
    effects.assign(url);
    return { status: "success", destination: { type: "authorize" } };
  }

  function rememberAuthorization(result: ChallengeOrVoid): void {
    if (result && typeof result === "object" && result.authorizationURL) {
      state.authorizationURL = result.authorizationURL;
    }
  }

  async function refreshCredentials(): Promise<void> {
    const result = await ops.webAuthnCredentials();
    state.credentials = result.credentials ?? [];
  }

  async function submit(intent: AuthIntent): Promise<AuthResult> {
    state.busy = true;
    state.error = null;
    try {
      const invalid = validate(intent);
      if (invalid) {
        return failed({
          code: invalid.code,
          key: invalid.key,
        });
      }

      switch (intent.kind) {
        case "login": {
          const result = intent.sso
            ? await ops.ssoLogin({
                identifier: intent.identifier,
                password: intent.password,
                ...(intent.captcha ? { captcha: intent.captcha } : {}),
              })
            : await ops.login({
                identifier: intent.identifier,
                password: intent.password,
                ...(intent.captcha ? { captcha: intent.captcha } : {}),
              });
          rememberAuthorization(result);
          const challenge = challengeOf(result, intent.sso ? "ssoLogin" : "login");
          if (challenge) {
            state.challenge = challenge;
            effects.navigate("mfa");
            return { status: "mfa-required", challenge };
          }
          return await authorize();
        }
        case "forgotPassword":
          await ops.forgotPassword(intent.identifier, intent.captcha);
          state.screen = "sent";
          return okScreen("sent");
        case "resetPassword":
          await ops.resetPassword(intent.token, intent.password);
          state.screen = "done";
          return okScreen("done");
        case "verifyEmail":
          await ops.verifyEmail(intent.token);
          state.screen = "done";
          return okScreen("done");
        case "resendVerification":
          await ops.resendEmailVerification(intent.identifier);
          state.screen = "sent";
          return okScreen("sent");
        case "register":
          await ops.register({
            ...(intent.phone ? { phone: intent.phone } : {}),
            ...(intent.email ? { email: intent.email } : {}),
            ...(intent.displayName ? { displayName: intent.displayName } : {}),
            password: intent.password,
          });
          state.screen = "done";
          return okScreen("done");
        case "mfa": {
          // 页面不读 challenge；token 从 module 持有的挑战态取。
          const token = state.challenge?.token;
          const result = (await ops.verifyMfa(intent.code, token)) as MfaVerifyResult | void;
          if (!result || !result.ok) {
            // TOTP 输错：后端重签了新 token，换掉旧挑战让用户续试；
            // 次数用尽或旧 adapter 返回 void：清空挑战，要求重新输密码。
            const retryToken = result && "retryToken" in result ? result.retryToken : undefined;
            if (retryToken && state.challenge) {
              state.challenge = { ...state.challenge, token: retryToken };
            } else {
              state.challenge = null;
            }
            return failed({
              code: "MFA_FAILED",
              key: MESSAGE_KEYS.mfaFailed,
            });
          }
          state.challenge = null;
          return await authorize();
        }
        case "mfaEnroll": {
          const token = challengeToken();
          if (!token) {
            return failed({
              code: "VALIDATION_CHALLENGE_MISSING",
              key: MESSAGE_KEYS.mfaChallengeMissing,
            });
          }
          state.enrollment = await ops.mfaEnroll(token);
          state.screen = "enroll";
          return okScreen("enroll");
        }
        case "mfaConfirm": {
          const token = challengeToken();
          if (!token) {
            return failed({
              code: "VALIDATION_CHALLENGE_MISSING",
              key: MESSAGE_KEYS.mfaChallengeMissing,
            });
          }
          const delivered = await ops.mfaConfirm(intent.code, token);
          if (delivered.authorization_url) state.authorizationURL = delivered.authorization_url;
          state.enrollment = null;
          state.challenge = null;
          return await authorize();
        }
        case "passkeyLogin": {
          const ceremony = await ops.webAuthnLoginBegin(intent.identifier.trim());
          const credential = await ops.passkey(ceremony.options, "get");
          await ops.webAuthnLoginFinish(ceremony.session_id, credential);
          return await authorize();
        }
        case "passkeyRegister": {
          const ceremony = await ops.webAuthnRegisterBegin();
          const credential = await ops.passkey(ceremony.options, "create");
          await ops.webAuthnRegisterFinish(ceremony.session_id, credential);
          await refreshCredentials();
          return { status: "success", destination: { type: "refresh-credentials" } };
        }
        case "passkeyRemove": {
          await ops.webAuthnDeleteCredential(intent.credentialID);
          await refreshCredentials();
          return { status: "success", destination: { type: "refresh-credentials" } };
        }
        default: {
          const exhaustive: never = intent;
          return exhaustive;
        }
      }
    } catch (error) {
      const code = readErrorCode(error, "AUTH_FAILED");
      // 邮箱验证是认证未完成：密码正确但未验证时导航到验证页，不暴露为普通失败。
      if (code === "EMAIL_VERIFICATION_REQUIRED") {
        state.error = null;
        effects.navigate("verify-email");
        return { status: "success", destination: { type: "screen", screen: "sent" } };
      }
      const errorResult: AuthFailure = {
        code,
        key: failureKeyOf(code, intent.kind),
      };
      state.error = errorResult;
      return failed(errorResult);
    } finally {
      state.busy = false;
    }
  }

  function reset(): void {
    state.busy = false;
    state.error = null;
    state.challenge = null;
    state.screen = null;
    state.authorizationURL = null;
    state.enrollment = null;
  }

  return {
    submit,
    // 只读快照引用：调用方拿到的是同一个对象，React 绑定在 submit 后 bump 触发重渲染。
    get state(): AuthState {
      return state;
    },
    refreshCredentials,
    reset,
  };
}
