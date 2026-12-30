// C4 核心：框架无关的认证提交深模块。
// 直接驱动 IAMClient（零 1:1 镜像 AuthOperations 包装层），仅通过 3 方法 AuthEffects 隔离浏览器副作用。
// 不变量：validate 在 module 内且失败零 IO；needs_mfa 挑战由 module 持有；
// PKCE 授权跳转只在一处；busy 在发 IO 前落、finally 清；IAMError.code 原样保留，服务端原文永不进入未认证 UI。

import { readIAMError, type IAMClient } from "@iam/sdk-js";
import { failureKeyOf } from "./auth-failure.ts";
import { normalizeLogin, normalizeVerification } from "./challenge-normalizer.ts";
import { MESSAGE_KEYS, type MessageKey } from "./messages.ts";

export { AUTH_MESSAGE_KEYS } from "./messages.ts";
import type {
  AuthEffects,
  AuthFailure,
  AuthIntent,
  AuthResult,
  AuthState,
  AuthTransaction,
  LoginOutcome,
  SuccessScreen,
  WebAuthnCredentialView,
} from "./ports.ts";

export type {
  AuthEffects,
  AuthFailure,
  AuthIntent,
  AuthResult,
  AuthState,
  AuthTransaction,
  CaptchaRef,
  Destination,
  LoginOutcome,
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

function readErrorCode(error: unknown, fallback = "AUTH_FAILED"): string {
  return readIAMError(error, fallback, fallback).code;
}

function readErrorDetails(error: unknown): Record<string, unknown> | null {
  const details = readIAMError(error, "AUTH_FAILED", "").details;
  return details && typeof details === "object" ? details as Record<string, unknown> : null;
}

/**
 * 前置校验：校验失败时 submit 直接返回，不触碰任何网络 IO。
 * 只产出安全文案 key；渲染期翻译由宿主完成，module 不保存任何可读文本。
 */
function validate(intent: AuthIntent): ValidationFailure | null {
  switch (intent.kind) {
    case "login":
      if (!intent.identifier.trim() || !intent.password) {
        return { code: "VALIDATION_CREDENTIALS_REQUIRED", key: MESSAGE_KEYS.loginRequired };
      }
      return null;
    case "ldapLogin":
      if (!intent.providerKey.trim() || !intent.username.trim() || !intent.password) {
        return { code: "VALIDATION_CREDENTIALS_REQUIRED", key: MESSAGE_KEYS.loginRequired };
      }
      return null;
    case "forgotPassword":
      if (!intent.identifier.trim()) {
        return { code: "VALIDATION_IDENTIFIER_REQUIRED", key: MESSAGE_KEYS.identifierRequired };
      }
      return null;
    case "register":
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

function okScreen(screen: Exclude<SuccessScreen, null>): AuthResult {
  return { status: "success", destination: { type: "screen", screen } };
}

/**
 * 生产与测试共用的状态机工厂。
 * client 可直接传 IAMClient 实例或解析函数（React provider 在运行配置重载后按需取新实例），
 * 测试经 stubbed fetch 构造真实 IAMClient，直接覆盖 URL / method / wire 载荷。
 */
export function createAuthTransaction(
  clientInput: IAMClient | (() => IAMClient),
  effects: AuthEffects,
): AuthTransaction {
  const resolveClient = typeof clientInput === "function" ? clientInput : () => clientInput;
  const clientFor = (tenantID?: string): IAMClient => {
    const base = resolveClient();
    return tenantID ? base.forTenant(tenantID) : base;
  };

  let state: AuthState = {
    busy: false,
    error: null,
    challenge: null,
    credentials: [],
    screen: null,
    authorizationURL: null,
    enrollment: null,
  };
  const listeners = new Set<() => void>();

  function patch(next: Partial<AuthState>): void {
    let changed = false;
    for (const key of Object.keys(next) as Array<keyof AuthState>) {
      if (!Object.is(state[key], next[key])) {
        changed = true;
        break;
      }
    }
    if (!changed) return;
    state = { ...state, ...next };
    for (const listener of [...listeners]) listener();
  }

  function subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  function failed(error: AuthFailure): AuthResult {
    patch({ error });
    return { status: "failed", error };
  }

  function challengeToken(): string | null {
    return state.challenge?.token ?? null;
  }

  async function authorize(): Promise<AuthResult> {
    const url = state.authorizationURL ?? await resolveClient().authorizeURL();
    patch({ authorizationURL: null });
    effects.assign(url);
    return { status: "success", destination: { type: "authorize" } };
  }

  async function completeLoginOutcome(outcome: LoginOutcome): Promise<AuthResult> {
    if (outcome.authorizationURL) patch({ authorizationURL: outcome.authorizationURL });
    if (outcome.challenge) {
      patch({ challenge: outcome.challenge });
      effects.navigate("mfa");
      return { status: "mfa-required", challenge: outcome.challenge };
    }
    return await authorize();
  }

  async function continueAuthorization(): Promise<AuthResult> {
    if (state.busy) return { status: "ignored" };
    patch({ busy: true, error: null });
    try {
      return await authorize();
    } catch (error) {
      const code = readErrorCode(error, "AUTH_FAILED");
      return failed({ code, key: failureKeyOf(code, "login") });
    } finally {
      patch({ busy: false });
    }
  }

  async function loadCredentials(): Promise<void> {
    const result = await resolveClient().webAuthnCredentials();
    patch({ credentials: (result.credentials ?? []) as WebAuthnCredentialView[] });
  }

  async function refreshCredentials(): Promise<void> {
    try {
      await loadCredentials();
      patch({ error: null });
    } catch (error) {
      patch({
        error: {
          code: readErrorCode(error, "CREDENTIAL_REFRESH_FAILED"),
          key: MESSAGE_KEYS.credentialRefreshFailed,
        },
      });
    }
  }

  async function submit(intent: AuthIntent): Promise<AuthResult> {
    if (state.busy) return { status: "ignored" };
    const invalid = validate(intent);
    if (invalid) {
      return failed({ code: invalid.code, key: invalid.key });
    }
    patch({ busy: true, error: null });
    try {
      switch (intent.kind) {
        case "login": {
          const client = clientFor(intent.tenantID);
          const authorization = client.authorizationBinding?.();
          const payload = {
            identifier: intent.identifier,
            password: intent.password,
            ...(intent.captcha ? { captcha: intent.captcha } : {}),
            ...(intent.termsVersionIDs?.length ? { termsVersionIDs: intent.termsVersionIDs } : {}),
            ...(authorization ? { authorization } : {}),
          };
          const outcome = await normalizeLogin(
            () => (intent.sso ? client.ssoLogin(payload) : client.login(payload)),
            intent.sso ? "ssoLogin" : "login",
          );
          return await completeLoginOutcome(outcome);
        }
        case "ldapLogin": {
          const client = clientFor(intent.tenantID);
          const outcome = await normalizeLogin(
            () => client.ldapLogin(intent.providerKey.trim(), intent.username.trim(), intent.password),
            "ssoLogin",
          );
          return await completeLoginOutcome(outcome);
        }
        case "forgotPassword":
          await resolveClient().forgotPassword({
            identifier: intent.identifier,
            ...(intent.captcha ? { captcha: intent.captcha } : {}),
          });
          patch({ screen: "sent" });
          return okScreen("sent");
        case "resetPassword":
          await resolveClient().resetPassword(intent.token, intent.password);
          patch({ screen: "done" });
          return okScreen("done");
        case "verifyEmail":
          await resolveClient().verifyEmail(intent.token);
          patch({ screen: "done" });
          return okScreen("done");
        case "resendVerification":
          await resolveClient().resendEmailVerification({
            identifier: intent.identifier,
            ...(intent.captcha ? { captcha: intent.captcha } : {}),
          });
          patch({ screen: "sent" });
          return okScreen("sent");
        case "register":
          await resolveClient().register({
            ...(intent.phone ? { phone: intent.phone } : {}),
            ...(intent.email ? { email: intent.email } : {}),
            ...(intent.displayName ? { display_name: intent.displayName } : {}),
            password: intent.password,
            ...(intent.termsVersionIDs?.length ? { terms_version_ids: intent.termsVersionIDs } : {}),
            ...(intent.captcha ? { captcha: intent.captcha } : {}),
          });
          patch({ screen: "done" });
          return okScreen("done");
        case "mfa": {
          const current = state.challenge;
          if (!current) {
            return failed({
              code: "VALIDATION_CHALLENGE_MISSING",
              key: MESSAGE_KEYS.mfaChallengeMissing,
            });
          }
          const result = await normalizeVerification(
            () => resolveClient().verifyMfa(intent.code, current.token),
            current,
          );
          if (result.ok) {
            patch(result.authorizationURL
              ? { authorizationURL: result.authorizationURL, challenge: null }
              : { challenge: null });
            return await authorize();
          }
          if (result.challenge) {
            if (result.challenge.purpose === "enroll") {
              patch({ challenge: result.challenge, enrollment: null, error: null });
              effects.navigate("mfa");
              return { status: "mfa-required", challenge: result.challenge };
            }
            patch({ challenge: result.challenge });
          } else {
            patch({ challenge: null });
          }
          return failed({
            code: "MFA_FAILED",
            key: MESSAGE_KEYS.mfaFailed,
          });
        }
        case "mfaEnroll": {
          const token = challengeToken();
          if (!token) {
            return failed({
              code: "VALIDATION_CHALLENGE_MISSING",
              key: MESSAGE_KEYS.mfaChallengeMissing,
            });
          }
          const enrollment = await resolveClient().enrollMfa(token);
          patch({
            enrollment: {
              secret: enrollment.secret,
              ...(enrollment.provision_uri ? { provision_uri: enrollment.provision_uri } : {}),
              ...(enrollment.recovery_codes ? { recovery_codes: enrollment.recovery_codes } : {}),
            },
            screen: "enroll",
          });
          return okScreen("enroll");
        }
        case "mfaConfirm": {
          const current = state.challenge;
          const token = challengeToken();
          if (!token) {
            return failed({
              code: "VALIDATION_CHALLENGE_MISSING",
              key: MESSAGE_KEYS.mfaChallengeMissing,
            });
          }
          try {
            const delivered = await resolveClient().confirmMfa(intent.code, token);
            patch(delivered.authorization_url
              ? { authorizationURL: delivered.authorization_url, enrollment: null, challenge: null }
              : { enrollment: null, challenge: null });
            return await authorize();
          } catch (confirmErr) {
            const confirmCode = readErrorCode(confirmErr, "");
            const details = readErrorDetails(confirmErr);
            const nextToken = details && typeof details.mfa_token === "string" ? details.mfa_token : "";
            if (nextToken && current) {
              patch({ challenge: { ...current, token: nextToken } });
            } else if (confirmCode === "INVALID_MFA_CHALLENGE") {
              patch({ challenge: null, enrollment: null });
            }
            throw confirmErr;
          }
        }
        case "passkeyLogin": {
          const client = resolveClient();
          const ceremony = await client.webAuthnLoginBegin(intent.identifier.trim());
          const credential = await effects.passkey(ceremony.options as Record<string, unknown>, "get");
          const authorization = client.authorizationBinding?.();
          const delivered = await client.webAuthnLoginFinish(ceremony.session_id, credential, authorization);
          if (delivered?.authorization_url) {
            patch({ authorizationURL: delivered.authorization_url });
          }
          return await authorize();
        }
        case "passkeyRegister": {
          const client = resolveClient();
          const ceremony = await client.webAuthnRegisterBegin();
          const credential = await effects.passkey(ceremony.options as Record<string, unknown>, "create");
          await client.webAuthnRegisterFinish(ceremony.session_id, credential);
          await loadCredentials();
          return { status: "success", destination: { type: "refresh-credentials" } };
        }
        case "passkeyRemove": {
          await resolveClient().webAuthnDeleteCredential(intent.credentialID);
          await loadCredentials();
          return { status: "success", destination: { type: "refresh-credentials" } };
        }
        default: {
          const exhaustive: never = intent;
          return exhaustive;
        }
      }
    } catch (error) {
      const code = readErrorCode(error, "AUTH_FAILED");
      if (code === "CAPTCHA_REQUIRED") {
        const details = readErrorDetails(error);
        const raw = details?.kinds;
        const kinds = Array.isArray(raw)
          ? raw.filter((k): k is "image" | "behavior" => k === "image" || k === "behavior")
          : [];
        patch({ error: null });
        return {
          status: "captcha-required",
          kinds: kinds.length > 0 ? kinds : ["image"],
        };
      }
      if (code === "EMAIL_VERIFICATION_REQUIRED") {
        patch({ error: null, screen: "sent" });
        effects.navigate("verify-email");
        return { status: "success", destination: { type: "screen", screen: "sent" } };
      }
      const errorResult: AuthFailure = {
        code,
        key: failureKeyOf(code, intent.kind),
      };
      return failed(errorResult);
    } finally {
      patch({ busy: false });
    }
  }

  function reset(): void {
    patch({
      busy: false,
      error: null,
      challenge: null,
      screen: null,
      authorizationURL: null,
      enrollment: null,
    });
  }

  return {
    submit,
    continueAuthorization,
    get state(): AuthState {
      return state;
    },
    subscribe,
    refreshCredentials,
    reset,
  };
}
