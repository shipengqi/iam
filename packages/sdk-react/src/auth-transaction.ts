// C4 核心：框架无关的认证提交状态机。
// 不变量：validate 在 module 内且失败零 IO；needs_mfa 挑战由 module 持有；
// PKCE 授权跳转只在一处；busy 在 finally 清；IAMError.code 原样保留。
// 约束：唯一运行时 import 是 error-normalize（纯函数），Node 22 可直接 node --test。

import { readErrorCode, readErrorMessage } from "./error-normalize.ts";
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
  key: string;
  fallback: string;
}

/**
 * module 会传给 AuthEffects.t 的全部 key。
 * 页面测试据此断言每个 key 都存在于 zhCN 字典。
 * 校验失败与认证失败使用不同 key：前者说明输入缺失，后者说明服务端拒绝。
 */
const MESSAGE_KEYS = {
  loginFailed: "login.failed",
  forgotFailed: "forgot.failed",
  resetFailed: "reset.failed",
  verifyFailed: "verify.failed",
  resendFailed: "verify.resendFailed",
  registerFailed: "register.failed",
  mfaFailed: "mfa.failed",
  passkeyLoginFailed: "passkey.loginFailed",
  passkeyRegisterFailed: "passkey.registerFailed",
  passkeyDeleteFailed: "passkey.deleteFailed",
  loginRequired: "login.credentialsRequired",
  resetTokenMissing: "reset.tokenMissing",
  verifyTokenMissing: "verify.tokenMissing",
  identifierRequired: "common.identifierRequired",
  resetPasswordRequired: "reset.passwordRequired",
  resetMismatch: "reset.mismatch",
  mfaCodeRequired: "mfa.codeRequired",
  mfaChallengeMissing: "mfa.challengeMissing",
  mfaEnrollFailed: "mfa.enrollFailed",
  mfaConfirmFailed: "mfa.confirmFailed",
} as const;

export const AUTH_MESSAGE_KEYS: readonly string[] = Object.freeze(Object.values(MESSAGE_KEYS));

/** 每种意图在服务端失败时使用的 i18n key。 */
const FAILURE_KEYS: Record<AuthIntent["kind"], string> = {
  login: MESSAGE_KEYS.loginFailed,
  forgotPassword: MESSAGE_KEYS.forgotFailed,
  resetPassword: MESSAGE_KEYS.resetFailed,
  verifyEmail: MESSAGE_KEYS.verifyFailed,
  resendVerification: MESSAGE_KEYS.resendFailed,
  register: MESSAGE_KEYS.registerFailed,
  mfa: MESSAGE_KEYS.mfaFailed,
  mfaEnroll: MESSAGE_KEYS.mfaEnrollFailed,
  mfaConfirm: MESSAGE_KEYS.mfaConfirmFailed,
  passkeyLogin: MESSAGE_KEYS.passkeyLoginFailed,
  passkeyRegister: MESSAGE_KEYS.passkeyRegisterFailed,
  passkeyRemove: MESSAGE_KEYS.passkeyDeleteFailed,
};

/**
 * 前置校验：校验失败时 submit 直接返回，不触碰任何 AuthOperations。
 * 覆盖原 Reset 页的 confirm 校验、MFA code、login 凭据与 Passkey 登录标识。
 */
function validate(intent: AuthIntent): ValidationFailure | null {
  switch (intent.kind) {
    case "login":
      if (!intent.identifier.trim() || !intent.password) {
        return { code: "VALIDATION_CREDENTIALS_REQUIRED", key: MESSAGE_KEYS.loginRequired, fallback: "请输入账号与密码" };
      }
      return null;
    case "forgotPassword":
      if (!intent.identifier.trim()) {
        return { code: "VALIDATION_IDENTIFIER_REQUIRED", key: MESSAGE_KEYS.identifierRequired, fallback: "请输入账号" };
      }
      return null;
    case "register":
      // 注册没有单一 identifier 字段：手机号/邮箱至少填一项，且密码非空。
      // 复用已有的校验专用 key，避免空表单直接打到服务端再显示「注册失败」。
      if (!(intent.phone ?? "").trim() && !(intent.email ?? "").trim()) {
        return { code: "VALIDATION_IDENTIFIER_REQUIRED", key: MESSAGE_KEYS.identifierRequired, fallback: "请输入手机号或邮箱" };
      }
      if (!intent.password) {
        return { code: "VALIDATION_PASSWORD_REQUIRED", key: MESSAGE_KEYS.resetPasswordRequired, fallback: "请输入密码" };
      }
      return null;
    case "verifyEmail":
      if (!intent.token.trim()) {
        return { code: "VALIDATION_TOKEN_MISSING", key: MESSAGE_KEYS.verifyTokenMissing, fallback: "验证链接无效" };
      }
      return null;
    case "resendVerification":
      if (!intent.identifier.trim()) {
        return { code: "VALIDATION_IDENTIFIER_REQUIRED", key: MESSAGE_KEYS.identifierRequired, fallback: "请输入邮箱" };
      }
      return null;
    case "resetPassword":
      if (!intent.token.trim()) {
        return { code: "VALIDATION_TOKEN_MISSING", key: MESSAGE_KEYS.resetTokenMissing, fallback: "重置链接无效" };
      }
      if (!intent.password || !intent.confirm) {
        return { code: "VALIDATION_PASSWORD_REQUIRED", key: MESSAGE_KEYS.resetPasswordRequired, fallback: "请输入新密码" };
      }
      if (intent.password !== intent.confirm) {
        return { code: "VALIDATION_MISMATCH", key: MESSAGE_KEYS.resetMismatch, fallback: "两次输入的密码不一致" };
      }
      return null;
    case "mfa":
    case "mfaConfirm":
      if (!intent.code.trim()) {
        return { code: "VALIDATION_CODE_REQUIRED", key: MESSAGE_KEYS.mfaCodeRequired, fallback: "请输入验证码" };
      }
      return null;
    case "mfaEnroll":
      return null;
    case "passkeyLogin":
      if (!intent.identifier.trim()) {
        return { code: "VALIDATION_IDENTIFIER_REQUIRED", key: MESSAGE_KEYS.identifierRequired, fallback: "请输入账号" };
      }
      return null;
    default:
      return null;
  }
}

/** i18n 兜底键优先，其次服务端可读文案。 */
function messageOf(error: unknown, intent: AuthIntent, effects: AuthEffects): string {
  const key = FAILURE_KEYS[intent.kind];
  const localized = effects.t(key, "");
  if (localized && localized !== key) return localized;
  return readErrorMessage(error, "操作失败，请重试");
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
          message: effects.t(invalid.key, invalid.fallback),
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
              message: effects.t(MESSAGE_KEYS.mfaFailed, "验证失败，请重试"),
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
              message: effects.t(MESSAGE_KEYS.mfaChallengeMissing, "认证挑战已失效，请重新登录"),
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
              message: effects.t(MESSAGE_KEYS.mfaChallengeMissing, "认证挑战已失效，请重新登录"),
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
        message: messageOf(error, intent, effects),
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
