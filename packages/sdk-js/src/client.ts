// 公共 API 实现：认证端点客户端 + OIDC 跳转/换发。
// HTTP 解析、PKCE 算法与 token 会话分别由 envelope / pkce / session 深模块持有，
// 本文件只做 adapter：注入租户头、Cookie 凭据与存储。

import type { Branding } from "@iam/ui";
import { IAMError, requestEnvelope } from "./envelope.ts";
import { hostedLoginURL as buildHostedLoginURL, type HostedLoginConfig } from "./hosted-login.ts";
import { requestOAuth, verifyIDToken, type TokenSet } from "./oauth.ts";
import {
  createPKCESession, pkceKeys,
  type PKCESession, type PKCEStorage,
} from "./pkce.ts";
import type {
  CaptchaAnswer, CaptchaChallenge, CaptchaMode, ForgotPasswordInput, IAMClientOptions,
  IntrospectDecision, LoginDelivery, MfaEnrollment, PublicTenantConfig,
  WebAuthnCeremony, WebAuthnCredentialInfo,
} from "./types.ts";

export class IAMClient {
  private readonly options: IAMClientOptions;
  readonly baseURL: string;
  readonly tenantID: string;
  private readonly clientID: string;
  private readonly redirectURI: string;
  private readonly issuer: string;
  private readonly resource: string;
  private readonly loginBase: string;
  private readonly pkce: PKCESession;

  constructor(options: IAMClientOptions) {
    this.options = options;
    this.baseURL = (options.baseURL || "").replace(/\/$/, "");
    this.tenantID = options.tenantID;
    this.clientID = options.clientID || "console";
    this.redirectURI = options.redirectURI || window.location.origin + "/";
    const baseIssuer = (options.issuer || this.baseURL || window.location.origin).replace(/\/$/, "");
    const domain = "/t/" + encodeURIComponent(this.tenantID);
    this.issuer = baseIssuer.endsWith(domain) ? baseIssuer : baseIssuer + domain;
    this.resource = options.resource || "iam-userinfo";
    this.loginBase = (options.loginBase || "").replace(/\/$/, "");
    this.pkce = createPKCESession(
      pkceKeys(options.pkceOwner || "sdk-js"),
      options.pkceStorage || browserSessionStorage(),
    );
  }

  private request<T>(path: string, init?: RequestInit): Promise<T> {
    // SDK adapter：公共端点走 SSO Cookie（credentials: include），Envelope 解析与
    // 错误语义交给共享 module。
    const headers = new Headers(init?.headers);
    headers.set("X-Tenant-ID", this.tenantID);
    return requestEnvelope<T>({
      url: this.baseURL + path,
      init,
      headers,
      credentials: "include",
    });
  }

  /**
   * 集中鉴权：把 token + 资源模板 + 动作交给 auth-service 判定（P1-6）。
   * 身份由服务端从 token 解析，请求体不接受 user_id——调用方无法伪造身份。
   * 策略拒绝返回 allowed=false（不抛错），认证失败抛 IAMError（401）。
   */
  introspect(input: {
    token: string;
    resource: string;
    action: string;
    orgID?: string;
    attrs?: Record<string, string>;
  }): Promise<IntrospectDecision> {
    if (!input.token || !input.resource || !input.action) {
      return Promise.reject(new IAMError("token, resource and action are required", "VALIDATION_ERROR"));
    }
    const headers = new Headers({ "Content-Type": "application/json", Authorization: `Bearer ${input.token}` });
    headers.set("X-Tenant-ID", this.tenantID);
    return requestEnvelope<IntrospectDecision>({
      url: this.baseURL + "/api/v1/introspect",
      headers,
      init: {
        method: "POST",
        body: JSON.stringify({
          token: input.token, resource: input.resource, action: input.action,
          org_id: input.orgID, attrs: input.attrs,
        }),
      },
      credentials: "include",
    });
  }

  getBranding(): Promise<Branding> {
    return this.request<Branding>(`/api/v1/public/tenants/${encodeURIComponent(this.tenantID)}/branding`);
  }

  getTenantConfig(): Promise<PublicTenantConfig> {
    return this.request<PublicTenantConfig>(`/api/v1/public/tenants/${encodeURIComponent(this.tenantID)}/config`);
  }

  /** 返回一个只替换租户标识的客户端，PKCE/回调等部署配置保持不变。 */
  forTenant(tenantID: string): IAMClient {
    if (!tenantID.trim()) {
      throw new IAMError("tenantID is required", "VALIDATION_ERROR");
    }
    return new IAMClient({ ...this.options, tenantID });
  }

  /**
   * 根据邮箱域名发现租户。此端点在租户上下文建立前调用，不能注入 X-Tenant-ID；
   * 服务端对未知域名返回显式 404，客户端不提供默认租户兜底。
   */
  async discoverTenant(email: string): Promise<string> {
    const identifier = email.trim();
    if (!identifier) {
      throw new IAMError("email is required", "VALIDATION_ERROR");
    }
    const data = await requestEnvelope<{ tenant_id: string }>({
      url: this.baseURL + "/api/v1/public/tenant-discovery?email=" + encodeURIComponent(identifier),
      credentials: "include",
    });
    if (!data?.tenant_id) {
      throw new IAMError("tenant discovery returned no tenant", "INVALID_RESPONSE");
    }
    return data.tenant_id;
  }

  getCaptcha(mode?: CaptchaMode): Promise<CaptchaChallenge> {
    const query = mode ? `?mode=${encodeURIComponent(mode)}` : "";
    return this.request<CaptchaChallenge>(`/api/v1/captcha${query}`);
  }

  login(input: {
    identifier: string;
    password: string;
    captcha?: CaptchaAnswer;
    /** SSO 关闭时的一次性授权绑定；必须与随后 /authorize 参数逐项一致。 */
    authorization?: Record<string, unknown>;
  }): Promise<LoginDelivery> {
    return this.request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({
        identifier: input.identifier,
        password: input.password,
        captcha_id: input.captcha?.id,
        captcha_mode: input.captcha?.mode,
        captcha_answer: input.captcha?.text,
        captcha_x: input.captcha?.x,
        captcha_y: input.captcha?.y,
        captcha_angle: input.captcha?.angle,
        ...(input.authorization ? { authorization: input.authorization } : {}),
      }),
    });
  }

  ssoLogin(input: {
    identifier: string;
    password: string;
    captcha?: CaptchaAnswer;
    authorization?: Record<string, unknown>;
  }): Promise<LoginDelivery> {
    // 与非 SSO login 完全一致：风控阈值命中后服务端要求 captcha，
    // SSO 分支若丢弃验证码会让用户输错几次密码后永久无法登录。
    return this.request("/api/v1/sso/login", {
      method: "POST",
      body: JSON.stringify({
        identifier: input.identifier,
        password: input.password,
        captcha_id: input.captcha?.id,
        captcha_mode: input.captcha?.mode,
        captcha_answer: input.captcha?.text,
        captcha_x: input.captcha?.x,
        captcha_y: input.captcha?.y,
        captcha_angle: input.captcha?.angle,
        ...(input.authorization ? { authorization: input.authorization } : {}),
      }),
    });
  }

  register(input: { phone?: string; email?: string; password: string; display_name?: string }): Promise<{ user_id: string }> {
    return this.request("/api/v1/auth/register", { method: "POST", body: JSON.stringify(input) });
  }

  forgotPassword(input: ForgotPasswordInput): Promise<{ message: string }> {
    return this.request("/api/v1/auth/forgot-password", {
      method: "POST",
      body: JSON.stringify({
        identifier: input.identifier,
        captcha_id: input.captcha?.id,
        captcha_mode: input.captcha?.mode,
        captcha_answer: input.captcha?.text,
        captcha_x: input.captcha?.x,
        captcha_y: input.captcha?.y,
        captcha_angle: input.captcha?.angle,
      }),
    });
  }

  resetPassword(token: string, password: string): Promise<{ message: string }> {
    return this.request("/api/v1/auth/reset-password", {
      method: "POST",
      body: JSON.stringify({ token, password }),
    });
  }

  verifyEmail(token: string): Promise<{ message: string }> {
    return this.request("/api/v1/auth/email-verification", {
      method: "POST",
      body: JSON.stringify({ token }),
    });
  }

  resendEmailVerification(identifier: string): Promise<{ message: string }> {
    return this.request("/api/v1/auth/email-verification/resend", {
      method: "POST",
      body: JSON.stringify({ identifier }),
    });
  }

  verifyMfa(code: string, mfaToken?: string): Promise<{ verified: boolean }> {
    return this.request("/api/v1/auth/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ code, ...(mfaToken ? { mfa_token: mfaToken } : {}) }),
    });
  }

  enrollMfa(mfaToken?: string): Promise<MfaEnrollment> {
    return this.request("/api/v1/auth/mfa/enroll", {
      method: "POST",
      body: JSON.stringify({ ...(mfaToken ? { mfa_token: mfaToken } : {}) }),
    });
  }

  confirmMfa(code: string, mfaToken?: string): Promise<LoginDelivery> {
    return this.request("/api/v1/auth/mfa/confirm", {
      method: "POST",
      body: JSON.stringify({ code, ...(mfaToken ? { mfa_token: mfaToken } : {}) }),
    });
  }

  webAuthnRegisterBegin(): Promise<WebAuthnCeremony> {
    return this.request("/api/v1/webauthn/register/begin", { method: "POST" });
  }

  webAuthnRegisterFinish(sessionID: string, credential: unknown): Promise<{ message: string }> {
    return this.request("/api/v1/webauthn/register/finish", {
      method: "POST", body: JSON.stringify({ session_id: sessionID, credential }),
    });
  }

  webAuthnLoginBegin(identifier: string): Promise<WebAuthnCeremony> {
    return this.request("/api/v1/webauthn/login/begin", {
      method: "POST", body: JSON.stringify({ identifier }),
    });
  }

  webAuthnLoginFinish(sessionID: string, credential: unknown): Promise<{ user_id: string }> {
    return this.request("/api/v1/webauthn/login/finish", {
      method: "POST", body: JSON.stringify({ session_id: sessionID, credential }),
    });
  }

  webAuthnCredentials(): Promise<{ credentials: WebAuthnCredentialInfo[] }> {
    return this.request("/api/v1/webauthn/credentials");
  }

  webAuthnDeleteCredential(credentialID: string): Promise<{ message: string }> {
    return this.request(`/api/v1/webauthn/credentials/${encodeURIComponent(credentialID)}`, { method: "DELETE" });
  }

  /**
   * 生成 OIDC 授权 URL。
   *
   * 两种模式：
   * - 直接模式（默认）：自己生成 PKCE verifier/state/nonce，verifier 存 sessionStorage，
   *   适合 pages-web 这类自身持有回调的登录页。
   * - 代理模式：当前页 URL 带 state/nonce/code_challenge（由上游 app 生成），则复用之，
   *   **不生成也不存 verifier**——verifier 留在上游 app，code 回到上游后由它换 token。
   *   这支撑「console 跳托管登录页 → 登录后授权回调回 console」的集中鉴权链路。
   *
   * 参数先推送到 PAR（RFC 9126），authorize 只携带 client_id + request_uri：
   * 租户默认强制 PAR，裸参数会被 auth-service 拒绝（FAPI 2.0）。
   * 推送与跳转同源（部署把 /oauth2 反代到 auth-service），因此不需要 CORS。
   */
  async authorizeURL(): Promise<string> {
    const external = externalPKCEParams();
    let state: string;
    let nonce: string;
    let challenge: string;
    if (external) {
      // 代理模式：参数来自上游 app，这里不生成也不存任何 PKCE 状态。
      ({ state, nonce, challenge } = external);
    } else {
      ({ state, nonce, challenge } = await this.pkce.begin());
    }
    const requestURI = await this.pushAuthorizationRequest({
      client_id: this.clientID,
      redirect_uri: this.redirectURI,
      response_type: "code",
      scope: "openid profile",
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: "S256",
      tenant_id: this.tenantID,
      resource: external?.resource || this.resource,
    });
    // authorize 只接受 PAR 签发的引用；参数本身不再出现在 URL 上
    // （不进访问日志 / 浏览器历史 / Referer，也不受 URL 长度限制）。
    const query = new URLSearchParams({
      client_id: this.clientID,
      request_uri: requestURI,
    });
    return `${this.issuer}/oauth2/authorize?${query.toString()}`;
  }

  /**
   * 把授权参数推送到 PAR 端点，返回 request_uri。
   * 失败即抛错：授权参数不合法时不应把用户送去登录页再失败。
   */
  private async pushAuthorizationRequest(params: Record<string, string>): Promise<string> {
    const response = await fetch(`${this.issuer}/oauth2/par`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      credentials: "include",
      body: new URLSearchParams(params).toString(),
    });
    const body = await response.json().catch(() => null) as { request_uri?: string; error?: string } | null;
    if (!response.ok || !body?.request_uri) {
      throw new IAMError(
        `PAR 被拒绝：${body?.error || response.status}`,
        "VALIDATION_ERROR", body, response.status,
      );
    }
    return body.request_uri;
  }

  /**
   * 发起托管登录：生成并保存 PKCE，返回托管登录页的握手 URL。
   * 调用方负责跳转（window.location.assign）；本方法不改动当前页面。
   * verifier 留在本域 PKCE 存储，只把 challenge 交给托管页。
   */
  async hostedLoginURL(): Promise<string> {
    if (!this.loginBase) {
      throw new IAMError("loginBase 未配置，无法发起托管登录", "VALIDATION_ERROR");
    }
    const { state, nonce, challenge } = await this.pkce.begin();
    const config: HostedLoginConfig = {
      loginBase: this.loginBase,
      tenantID: this.tenantID,
      clientID: this.clientID,
      redirectURI: this.redirectURI,
      resource: this.resource,
    };
    return buildHostedLoginURL(config, { state, nonce, challenge });
  }

  /**
   * 完成托管登录回调：校验 state → 用本域 verifier 换 token。
   * state 不匹配或 PKCE 会话已被消费时抛 IAMError(INVALID_GRANT)，
   * 调用方应重新发起登录，绝不重试同一个 code。
   */
  async completeHostedLogin(search?: string): Promise<TokenSet> {
    const params = new URLSearchParams(
      search ?? (typeof window === "undefined" ? "" : window.location.search),
    );
    const code = params.get("code") || "";
    const state = params.get("state") || "";
    if (!code) throw new IAMError("授权回调缺少 code", "VALIDATION_ERROR");
    // state 校验 + verifier/nonce 取回由 PKCE 会话收口：一次性，绝不重放。
    const consumed = this.pkce.take(state);
    if (!consumed) {
      throw new IAMError("授权回调 state 不匹配或会话已过期", "INVALID_GRANT");
    }
    return this.exchangeCode({
      code, codeVerifier: consumed.verifier, nonce: consumed.nonce,
    });
  }

  /** 用 refresh token 轮换新 token（RFC 6749 refresh_token grant）。 */
  async refreshToken(refreshToken: string, requestID?: string): Promise<TokenSet> {
    if (!refreshToken) {
      return Promise.reject(new IAMError("refresh token is required", "VALIDATION_ERROR"));
    }
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: this.clientID,
    });
    // 同一次刷新的重试必须保留原 request_id；参数指纹一致才能回取已提交结果。
    if (requestID) body.set("request_id", requestID);
    const tokens = await requestOAuth<TokenSet>({
      url: `${this.issuer}/oauth2/token`,
      headers: { "Content-Type": "application/x-www-form-urlencoded", "X-Tenant-ID": this.tenantID },
      init: { method: "POST", body: body.toString() },
    });
    if (tokens.id_token) await verifyIDToken(tokens.id_token, this.issuer, this.clientID);
    return tokens;
  }

  /**
   * 用授权码换取 token（form 编码，走 OIDC 标准端点而非 Envelope）。
   * 用于「上游 app 持有 verifier」的代理授权模式：code 回到上游后，
   * 上游用自己 sessionStorage 里的 verifier 调本方法完成换发。
   */
  async exchangeCode(input: {
    code: string;
    codeVerifier: string;
    nonce?: string;
    redirectURI?: string;
    clientID?: string;
  }): Promise<TokenSet> {
    if (!input.code || !input.codeVerifier) {
      return Promise.reject(new IAMError("code 与 codeVerifier 必填", "VALIDATION_ERROR"));
    }
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code: input.code,
      code_verifier: input.codeVerifier,
      client_id: input.clientID || this.clientID,
      redirect_uri: input.redirectURI || this.redirectURI,
    });
    // Standard protocol response; verify the ID Token before accepting login.
    const tokens = await requestOAuth<TokenSet>({
      url: `${this.issuer}/oauth2/token`,
      headers: { "Content-Type": "application/x-www-form-urlencoded", "X-Tenant-ID": this.tenantID },
      init: { method: "POST", body: body.toString() },
    });
    const nonce = input.nonce ?? this.pkce.takeNonce() ?? "";
    if (!tokens.id_token || !nonce) throw new IAMError("Missing ID Token or authorization nonce", "INVALID_ID_TOKEN");
    await verifyIDToken(tokens.id_token, this.issuer, input.clientID || this.clientID, nonce);
    return tokens;
  }
}

/** 若当前 URL 带外部 PKCE 参数（托管登录页代理授权），返回之；否则 null。 */
function externalPKCEParams(): { state: string; nonce: string; challenge: string; resource: string } | null {
  const q = new URLSearchParams(window.location.search);
  const state = q.get("state") || "";
  const nonce = q.get("nonce") || "";
  const challenge = q.get("code_challenge") || "";
  // 三个参数必须齐全才进入代理模式，避免半截参数破坏授权流程。
  return state && nonce && challenge ? { state, nonce, challenge, resource:q.get("resource") || "iam-userinfo" } : null;
}

/** SDK 直接模式的存储适配宿主：sessionStorage 由应用环境提供。 */
function browserSessionStorage(): PKCEStorage {
  return {
    get: (key) => sessionStorage.getItem(key),
    set: (key, value) => sessionStorage.setItem(key, value),
    remove: (key) => sessionStorage.removeItem(key),
  };
}
