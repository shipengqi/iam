// C4 核心：框架无关的认证提交状态机。
// 不变量：validate 在 module 内且失败零 IO；needs_mfa 挑战由 module 持有；
// PKCE 授权跳转只在一处；busy 在 finally 清；IAMError.code 原样保留。
// 约束：本文件零运行时 import（仅 import type），Node 22 可直接 node --test。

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
 * 前置校验：校验失败时 submit 直接返回，不触碰任何 AuthOperations。
 * 覆盖原 Reset 页的 confirm 校验、MFA code、login 凭据与 Passkey 登录标识。
 */
function validate(intent: AuthIntent): ValidationFailure | null {
  switch (intent.kind) {
    case "login":
      if (!intent.identifier.trim() || !intent.password) {
        return { code: "VALIDATION_CREDENTIALS_REQUIRED", key: "login.failed", fallback: "请输入账号与密码" };
      }
      return null;
    case "resetPassword":
      if (!intent.token.trim()) {
        return { code: "VALIDATION_TOKEN_MISSING", key: "reset.invalidDesc", fallback: "重置链接无效" };
      }
      if (!intent.password || !intent.confirm) {
        return { code: "VALIDATION_PASSWORD_REQUIRED", key: "reset.password", fallback: "请输入新密码" };
      }
      if (intent.password !== intent.confirm) {
        return { code: "VALIDATION_MISMATCH", key: "reset.mismatch", fallback: "两次输入的密码不一致" };
      }
      return null;
    case "mfa":
      if (!intent.code.trim()) {
        return { code: "VALIDATION_CODE_REQUIRED", key: "mfa.code", fallback: "请输入验证码" };
      }
      return null;
    case "passkeyLogin":
      if (!intent.identifier.trim()) {
        return { code: "VALIDATION_IDENTIFIER_REQUIRED", key: "common.identifier", fallback: "请输入账号" };
      }
      return null;
    default:
      return null;
  }
}

/** IAMError.code 优先；其余错误统一机器码 AUTH_FAILED。 */
function codeOf(error: unknown): string {
  if (error !== null && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string" && code.length > 0) return code;
  }
  return "AUTH_FAILED";
}

/** i18n 兜底键优先，其次服务端可读文案。 */
function messageOf(error: unknown, intent: AuthIntent, effects: AuthEffects): string {
  const localized = effects.t(`auth.${intent.kind}.failed`, "");
  if (localized && localized !== `auth.${intent.kind}.failed`) return localized;
  if (error instanceof Error && error.message) return error.message;
  if (error !== null && typeof error === "object" && "message" in error) {
    const message = (error as { message?: unknown }).message;
    if (typeof message === "string" && message) return message;
  }
  return "操作失败，请重试";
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
  };

  function challengeOf(result: ChallengeOrVoid, origin: MfaChallenge["origin"]): MfaChallenge | null {
    if (result && typeof result === "object" && result.needsMfa) {
      return {
        token: result.needsMfa.token,
        ...(result.needsMfa.expiresAt === undefined ? {} : { expiresAt: result.needsMfa.expiresAt }),
        origin,
      };
    }
    return null;
  }

  /** PKCE 跳转时机集中在此：authorizeURL 生成后立刻 assign，仅一次。 */
  async function authorize(): Promise<AuthResult> {
    const url = await ops.authorizeURL();
    effects.assign(url);
    return { status: "success", destination: { type: "authorize" } };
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
            ? await ops.ssoLogin({ identifier: intent.identifier, password: intent.password })
            : await ops.login({
                identifier: intent.identifier,
                password: intent.password,
                ...(intent.captcha ? { captcha: intent.captcha } : {}),
              });
          const challenge = challengeOf(result, intent.sso ? "ssoLogin" : "login");
          if (challenge) {
            state.challenge = challenge;
            effects.navigate("mfa");
            return { status: "mfa-required", challenge };
          }
          return await authorize();
        }
        case "forgotPassword":
          await ops.forgotPassword(intent.identifier);
          state.screen = "sent";
          return okScreen("sent");
        case "resetPassword":
          await ops.resetPassword(intent.token, intent.password);
          state.screen = "done";
          return okScreen("done");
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
          await ops.verifyMfa(intent.code, token);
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
      const errorResult: AuthFailure = {
        code: codeOf(error),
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

/** 编译期契约自检：工厂签名与唯一外部 seam 一致。 */
const _contract: (ops: AuthOperations, effects: AuthEffects) => AuthTransaction = createAuthTransaction;
void _contract;
