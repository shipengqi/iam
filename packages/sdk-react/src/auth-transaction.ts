// C4 核心：框架无关的认证提交状态机。
// 不变量：validate 在 module 内且失败零 IO；needs_mfa 挑战由 module 持有；
// PKCE 授权跳转只在一处；busy 在发 IO 前落、finally 清；IAMError.code 原样保留。
// 状态是冻结快照 + subscribe 同步通知：绑定层（React useSyncExternalStore）靠引用比较重渲染。
// 在途提交拒绝重入，重入调用返回 { status: "ignored" } 且不改写 state。
// 约束：运行时依赖只有错误形状读取与失败投影（auth-failure / messages），Node 22 可直接 node --test。

import { failureKeyOf } from "./auth-failure.ts";
import { readErrorCode, readErrorDetails } from "./error-normalize.ts";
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
  LoginOutcome,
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

function okScreen(screen: Exclude<SuccessScreen, null>): AuthResult {
  return { status: "success", destination: { type: "screen", screen } };
}

/** 生产与测试共用的状态机工厂。 */
export function createAuthTransaction(ops: AuthOperations, effects: AuthEffects): AuthTransaction {
  // 对外快照不可变：任何写入都换新对象并通知订阅者，绑定层靠引用比较重渲染。
  // 就地改写字段会让 React 看不到 busy=true，页面按钮在整个请求期间都不可禁用。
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

  /**
   * 唯一写入口。浅比较无变化时不换快照、不通知：
   * reset() 在页面挂载时幂等执行，绝不能因为「写了一遍同值」触发渲染循环。
   */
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
    // 复制一份再遍历：监听器内退订不得影响本轮通知。
    for (const listener of [...listeners]) listener();
  }

  function subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  /**
   * 失败投影：写入 state.error 后返回结果对象。
   * 页面只渲染 state.error，因此每个失败分支都必须经过这里，不能只返回 failed 结果。
   */
  function failed(error: AuthFailure): AuthResult {
    patch({ error });
    return { status: "failed", error };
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
    patch({ authorizationURL: null });
    effects.assign(url);
    return { status: "success", destination: { type: "authorize" } };
  }

  /** 提交路径使用：失败由 submit 的 catch 归一成当前意图的失败文案。 */
  async function loadCredentials(): Promise<void> {
    const result = await ops.webAuthnCredentials();
    patch({ credentials: result.credentials ?? [] });
  }

  /**
   * 后台刷新路径使用：失败写入可见错误态，不再让页面上的 void 调用变成 unhandled rejection。
   * 这里不重抛，因为刷新列表不是提交动作；提交动作仍走上面的 loadCredentials。
   */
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
    // 在途提交拥有状态机：重入直接丢弃，既不排队也不写错误态，
    // 否则第二次调用会把第一次的 busy / error 覆盖成误报。
    if (state.busy) return { status: "ignored" };
    const invalid = validate(intent);
    if (invalid) {
      return failed({
        code: invalid.code,
        key: invalid.key,
      });
    }
    // 先落 busy 再发 IO：页面据此禁用按钮、显示提交中，而不是等请求回来才知道。
    patch({ busy: true, error: null });
    try {
      switch (intent.kind) {
        case "login": {
          const outcome: LoginOutcome = intent.sso
            ? await ops.ssoLogin({
                identifier: intent.identifier,
                password: intent.password,
                ...(intent.captcha ? { captcha: intent.captcha } : {}),
                ...(intent.tenantID ? { tenantID: intent.tenantID } : {}),
                ...(intent.termsVersionIDs?.length ? { termsVersionIDs: intent.termsVersionIDs } : {}),
              })
            : await ops.login({
                identifier: intent.identifier,
                password: intent.password,
                ...(intent.captcha ? { captcha: intent.captcha } : {}),
                ...(intent.tenantID ? { tenantID: intent.tenantID } : {}),
                ...(intent.termsVersionIDs?.length ? { termsVersionIDs: intent.termsVersionIDs } : {}),
              });
          if (outcome.authorizationURL) patch({ authorizationURL: outcome.authorizationURL });
          if (outcome.challenge) {
            patch({ challenge: outcome.challenge });
            effects.navigate("mfa");
            return { status: "mfa-required", challenge: outcome.challenge };
          }
          return await authorize();
        }
        case "forgotPassword":
          await ops.forgotPassword(intent.identifier, intent.captcha);
          patch({ screen: "sent" });
          return okScreen("sent");
        case "resetPassword":
          await ops.resetPassword(intent.token, intent.password);
          patch({ screen: "done" });
          return okScreen("done");
        case "verifyEmail":
          await ops.verifyEmail(intent.token);
          patch({ screen: "done" });
          return okScreen("done");
        case "resendVerification":
          await ops.resendEmailVerification(intent.identifier, intent.captcha);
          patch({ screen: "sent" });
          return okScreen("sent");
        case "register":
          await ops.register({
            ...(intent.phone ? { phone: intent.phone } : {}),
            ...(intent.email ? { email: intent.email } : {}),
            ...(intent.displayName ? { displayName: intent.displayName } : {}),
            password: intent.password,
            ...(intent.termsVersionIDs?.length ? { termsVersionIDs: intent.termsVersionIDs } : {}),
            ...(intent.captcha ? { captcha: intent.captcha } : {}),
          });
          patch({ screen: "done" });
          return okScreen("done");
        case "mfa": {
          // 页面不读 challenge；归一化后的挑战由 module 持有并原样交给 adapter。
          const current = state.challenge;
          if (!current) {
            return failed({
              code: "VALIDATION_CHALLENGE_MISSING",
              key: MESSAGE_KEYS.mfaChallengeMissing,
            });
          }
          const result = await ops.verifyMfa(intent.code, current);
          if (result.ok) {
            patch(result.authorizationURL
              ? { authorizationURL: result.authorizationURL, challenge: null }
              : { challenge: null });
            return await authorize();
          }
          if (result.challenge) {
            // 服务端重签：purpose=enroll 表示有效恢复码/首登绑定已进入受限重绑，
            // 清掉旧绑定视图与错误横幅并导航到 mfa 屏；purpose=login 表示验证码输错，换 token 续试。
            if (result.challenge.purpose === "enroll") {
              patch({ challenge: result.challenge, enrollment: null, error: null });
              effects.navigate("mfa");
              return { status: "mfa-required", challenge: result.challenge };
            }
            patch({ challenge: result.challenge });
          } else {
            patch({ challenge: null }); // 次数用尽：要求重新输密码。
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
          patch({ enrollment: await ops.mfaEnroll(token), screen: "enroll" });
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
            const delivered = await ops.mfaConfirm(intent.code, token);
            patch(delivered.authorization_url
              ? { authorizationURL: delivered.authorization_url, enrollment: null, challenge: null }
              : { enrollment: null, challenge: null });
            return await authorize();
          } catch (confirmErr) {
            // confirmMfa 消费原 mfa_token，验证码错误时服务端在 details.mfa_token 重签新令牌；
            // 必须同步替换 state.challenge.token，否则输错一次后后续重试永远报 INVALID_MFA_CHALLENGE。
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
          const ceremony = await ops.webAuthnLoginBegin(intent.identifier.trim());
          const credential = await ops.passkey(ceremony.options, "get");
          const delivered = await ops.webAuthnLoginFinish(ceremony.session_id, credential);
          if (delivered?.authorization_url) {
            patch({ authorizationURL: delivered.authorization_url });
          }
          return await authorize();
        }
        case "passkeyRegister": {
          const ceremony = await ops.webAuthnRegisterBegin();
          const credential = await ops.passkey(ceremony.options, "create");
          await ops.webAuthnRegisterFinish(ceremony.session_id, credential);
          await loadCredentials();
          return { status: "success", destination: { type: "refresh-credentials" } };
        }
        case "passkeyRemove": {
          await ops.webAuthnDeleteCredential(intent.credentialID);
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
      // 需要人机校验是服务端指令，不是失败：不写 state.error，页面按 kinds 渲染。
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
      // 邮箱验证是认证未完成：密码正确但未验证时导航到验证页并切到 sent 屏，不暴露为普通失败。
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
    // 只读快照：每次写入都换新对象，绑定层靠引用比较判定是否重渲染。
    get state(): AuthState {
      return state;
    },
    subscribe,
    refreshCredentials,
    reset,
  };
}
