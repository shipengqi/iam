// C4 核心：框架无关的认证提交深模块。
// 直接驱动 IAMClient（零 1:1 镜像 AuthOperations 包装层），仅通过 3 方法 AuthEffects 隔离浏览器副作用。
// 不变量：validate 在 module 内且失败零 IO；needs_mfa 挑战由 module 持有；
// PKCE 授权跳转只在一处；busy 在发 IO 前落、finally 清；IAMError.code 原样保留，服务端原文永不进入未认证 UI。

import { readIAMError, type IAMClient, type PublicTenantConfig } from "@iam/sdk-js";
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
  AuthTransactionOptions,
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
  AuthTransactionOptions,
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
 * 在途租约独立于视图代次：reset 废弃结果，但不能释放尚未完成的提交。
 */
export function createAuthTransaction(
  clientInput: IAMClient | (() => IAMClient),
  effects: AuthEffects,
  optionsInput: AuthTransactionOptions | (() => AuthTransactionOptions) = {},
): AuthTransaction {
  const resolveClient = typeof clientInput === "function" ? clientInput : () => clientInput;
  const resolveOptions = typeof optionsInput === "function" ? optionsInput : () => optionsInput;
  let activeTenantID: string | undefined;
  let discovery: { identifier: string; tenantID: string; config: PublicTenantConfig } | null = null;
  const clientFor = (tenantID = activeTenantID): IAMClient => {
    const base = resolveClient();
    return tenantID && tenantID !== base.tenantID ? base.forTenant(tenantID) : base;
  };

  let state: AuthState = {
    busy: false, error: null, challenge: null, credentials: [],
    screen: null, authorizationURL: null, enrollment: null,
  };
  const listeners = new Set<() => void>();
  let generation = 0;
  let inFlight: { generation: number } | null = null;
  let currentScreen: string | null = null;
  const superseded = Symbol("superseded");

  function patch(next: Partial<AuthState>): void {
    if (!(Object.keys(next) as Array<keyof AuthState>).some(key => !Object.is(state[key], next[key]))) return;
    state = { ...state, ...next };
    for (const listener of [...listeners]) listener();
  }

  function subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => { listeners.delete(listener); };
  }

  function failed(error: AuthFailure): AuthResult {
    patch({ error });
    return { status: "failed", error };
  }

  function reset(): void {
    generation++;
    discovery = null;
    patch({ error: null, challenge: null, screen: null, authorizationURL: null, enrollment: null });
  }

  function enterScreen(screen: string): void {
    if (currentScreen === screen) return;
    const previous = currentScreen;
    currentScreen = screen;
    if (previous !== null) reset();
  }

  function navigate(screen: "mfa" | "login" | "verify-email"): void {
    // 模块发起的续接已经发布对应状态，路由绑定不得再次清空它。
    currentScreen = screen;
    effects.navigate(screen);
  }

  interface Operation {
    client: IAMClient;
    check(): void;
    wait<T>(promise: Promise<T>): Promise<T>;
  }

  async function run(kind: AuthIntent["kind"], action: (op: Operation) => Promise<AuthResult>): Promise<AuthResult> {
    if (inFlight) return { status: "ignored" };
    const lease = { generation };
    inFlight = lease;
    patch({ busy: true, error: null });
    try {
      const op: Operation = {
        client: clientFor(),
        check(): void {
          if (lease.generation !== generation) throw superseded;
        },
        async wait<T>(promise: Promise<T>): Promise<T> {
          const value = await promise;
          if (lease.generation !== generation) throw superseded;
          return value;
        },
      };
      if (lease.generation !== generation) throw superseded;
      return await action(op);
    } catch (error) {
      if (lease.generation !== generation || error === superseded) return { status: "ignored" };
      const code = readErrorCode(error, "AUTH_FAILED");
      if (code === "CAPTCHA_REQUIRED") {
        const raw = readErrorDetails(error)?.kinds;
        const kinds = Array.isArray(raw)
          ? raw.filter((k): k is "image" | "behavior" => k === "image" || k === "behavior") : [];
        patch({ error: null });
        return { status: "captcha-required", kinds: kinds.length ? kinds : ["image"] };
      }
      if (code === "EMAIL_VERIFICATION_REQUIRED") {
        patch({ error: null, screen: "sent" });
        navigate("verify-email");
        return okScreen("sent");
      }
      return failed({ code, key: failureKeyOf(code, kind) });
    } finally {
      if (inFlight === lease) {
        inFlight = null;
        patch({ busy: false });
      }
    }
  }

  async function authorize(op: Operation): Promise<AuthResult> {
    op.check();
    const url = state.authorizationURL ?? await op.wait(op.client.authorizeURL());
    patch({ authorizationURL: null });
    op.check();
    effects.assign(url);
    return { status: "success", destination: { type: "authorize" } };
  }

  async function completeLoginOutcome(op: Operation, outcome: LoginOutcome): Promise<AuthResult> {
    op.check();
    if (outcome.authorizationURL) patch({ authorizationURL: outcome.authorizationURL });
    if (outcome.challenge) {
      patch({ challenge: outcome.challenge });
      op.check();
      navigate("mfa");
      return { status: "mfa-required", challenge: outcome.challenge };
    }
    return await authorize(op);
  }

  function continueAuthorization(): Promise<AuthResult> {
    return run("login", authorize);
  }

  async function loadCredentials(op: Operation): Promise<void> {
    const result = await op.wait(op.client.webAuthnCredentials());
    patch({ credentials: (result.credentials ?? []) as WebAuthnCredentialView[] });
  }

  async function refreshCredentials(): Promise<void> {
    const version = generation;
    try {
      const result = await clientFor().webAuthnCredentials();
      if (version !== generation) return;
      patch({ credentials: (result.credentials ?? []) as WebAuthnCredentialView[], error: null });
    } catch (error) {
      if (version !== generation) return;
      patch({ error: { code: readErrorCode(error, "CREDENTIAL_REFRESH_FAILED"), key: MESSAGE_KEYS.credentialRefreshFailed } });
    }
  }

  async function verify(op: Operation, code: string, confirm: boolean): Promise<AuthResult> {
    const current = state.challenge;
    if (!current) return failed({ code: "VALIDATION_CHALLENGE_MISSING", key: MESSAGE_KEYS.mfaChallengeMissing });
    const result = await op.wait(normalizeVerification(
      () => confirm ? op.client.confirmMfa(code, current.token) : op.client.verifyMfa(code, current.token),
      current,
    ));
    if (result.ok) {
      patch({ challenge: null, enrollment: null, screen: null,
        ...(result.authorizationURL ? { authorizationURL: result.authorizationURL } : {}) });
      return await authorize(op);
    }
    if (result.challenge) {
      patch({ challenge: result.challenge });
      if (!confirm && result.challenge.purpose === "enroll") {
        patch({ enrollment: null, screen: null, error: null });
        op.check();
        navigate("mfa");
        return { status: "mfa-required", challenge: result.challenge };
      }
    } else {
      patch({ challenge: null, enrollment: null, screen: null });
    }
    return failed({ code: confirm ? result.code : "MFA_FAILED", key: failureKeyOf(result.code, confirm ? "mfaConfirm" : "mfa") });
  }

  async function submit(intent: AuthIntent): Promise<AuthResult> {
    if (inFlight) return { status: "ignored" };
    const invalid = validate(intent);
    if (invalid) return failed({ code: invalid.code, key: invalid.key });
    return run(intent.kind, async op => {
      switch (intent.kind) {
        case "login": {
          const identifier = intent.identifier.trim();
          const options = resolveOptions();
          let sso = intent.sso;
          let tenantID = intent.tenantID;
          if (!tenantID && options.onTenantResolved && identifier.includes("@")) {
            if (!discovery || discovery.identifier !== identifier) {
              // 先读完整安全策略再绑定；失败不沿用上一次邮箱的租户。
              discovery = null;
              tenantID = await op.wait(resolveClient().discoverTenant(identifier));
              const config = await op.wait(clientFor(tenantID).getTenantConfig());
              discovery = { identifier, tenantID, config };
            }
            tenantID = discovery.tenantID;
            sso = discovery.config.auth.sso_enabled === true;
            activeTenantID = tenantID;
            op.client = clientFor(tenantID);
            options.onTenantResolved(tenantID);
          } else {
            activeTenantID = tenantID ?? resolveClient().tenantID;
            op.client = clientFor();
          }
          patch({ challenge: null, enrollment: null, screen: null, authorizationURL: null });
          const authorization = op.client.authorizationBinding?.();
          const payload = {
            identifier: intent.identifier, password: intent.password,
            ...(intent.captcha ? { captcha: intent.captcha } : {}),
            ...(intent.termsVersionIDs?.length ? { termsVersionIDs: intent.termsVersionIDs } : {}),
            ...(authorization ? { authorization } : {}),
          };
          const outcome = await op.wait(normalizeLogin(
            () => sso ? op.client.ssoLogin(payload) : op.client.login(payload), sso ? "ssoLogin" : "login",
          ));
          return await completeLoginOutcome(op, outcome);
        }
        case "ldapLogin": {
          activeTenantID = intent.tenantID ?? activeTenantID ?? resolveClient().tenantID;
          op.client = clientFor();
          patch({ challenge: null, enrollment: null, screen: null, authorizationURL: null });
          const outcome = await op.wait(normalizeLogin(
            () => op.client.ldapLogin(intent.providerKey.trim(), intent.username.trim(), intent.password), "ssoLogin",
          ));
          return await completeLoginOutcome(op, outcome);
        }
        case "forgotPassword":
          await op.wait(op.client.forgotPassword({ identifier: intent.identifier, ...(intent.captcha ? { captcha: intent.captcha } : {}) }));
          patch({ screen: "sent" });
          return okScreen("sent");
        case "resetPassword":
          await op.wait(op.client.resetPassword(intent.token, intent.password));
          patch({ screen: "done" });
          return okScreen("done");
        case "verifyEmail":
          await op.wait(op.client.verifyEmail(intent.token));
          patch({ screen: "done" });
          return okScreen("done");
        case "resendVerification":
          await op.wait(op.client.resendEmailVerification({ identifier: intent.identifier, ...(intent.captcha ? { captcha: intent.captcha } : {}) }));
          patch({ screen: "sent" });
          return okScreen("sent");
        case "register":
          await op.wait(op.client.register({
            ...(intent.phone ? { phone: intent.phone } : {}), ...(intent.email ? { email: intent.email } : {}),
            ...(intent.displayName ? { display_name: intent.displayName } : {}), password: intent.password,
            ...(intent.termsVersionIDs?.length ? { terms_version_ids: intent.termsVersionIDs } : {}),
            ...(intent.captcha ? { captcha: intent.captcha } : {}),
          }));
          patch({ screen: "done" });
          return okScreen("done");
        case "mfa": return await verify(op, intent.code, false);
        case "mfaConfirm": return await verify(op, intent.code, true);
        case "mfaEnroll": {
          const token = state.challenge?.token;
          if (!token) return failed({ code: "VALIDATION_CHALLENGE_MISSING", key: MESSAGE_KEYS.mfaChallengeMissing });
          const enrollment = await op.wait(op.client.enrollMfa(token));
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
        case "passkeyLogin": {
          const ceremony = await op.wait(op.client.webAuthnLoginBegin(intent.identifier.trim()));
          const credential = await op.wait(effects.passkey(ceremony.options as Record<string, unknown>, "get"));
          const delivered = await op.wait(op.client.webAuthnLoginFinish(ceremony.session_id, credential, op.client.authorizationBinding?.()));
          if (delivered?.authorization_url) patch({ authorizationURL: delivered.authorization_url });
          return await authorize(op);
        }
        case "passkeyRegister": {
          const ceremony = await op.wait(op.client.webAuthnRegisterBegin());
          const credential = await op.wait(effects.passkey(ceremony.options as Record<string, unknown>, "create"));
          await op.wait(op.client.webAuthnRegisterFinish(ceremony.session_id, credential));
          await loadCredentials(op);
          return { status: "success", destination: { type: "refresh-credentials" } };
        }
        case "passkeyRemove":
          await op.wait(op.client.webAuthnDeleteCredential(intent.credentialID));
          await loadCredentials(op);
          return { status: "success", destination: { type: "refresh-credentials" } };
        default: {
          const exhaustive: never = intent;
          return exhaustive;
        }
      }
    });
  }

  return { submit, continueAuthorization, get state(): AuthState { return state; }, subscribe, refreshCredentials, enterScreen, reset };
}
