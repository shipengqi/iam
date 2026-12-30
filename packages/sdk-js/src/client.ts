// 公共 API 实现：认证端点客户端 + OIDC 跳转/换发。
// HTTP 解析、PKCE 算法与 token 会话分别由 envelope / pkce / session 深模块持有，
// 本文件只做 adapter：注入租户头、Cookie 凭据与存储。

import type { Branding } from "@iam/ui";
import {
  authorizationCallbackFailure, readAuthorizationCallback,
} from "./callback.ts";
import { IAMError, requestEnvelope, requestRawResponse } from "./envelope.ts";
import { hostedLoginURL as buildHostedLoginURL, type HostedLoginConfig } from "./hosted-login.ts";
import { requestOAuth, verifyIDToken, type TokenSet } from "./oauth.ts";
import {
  createPKCESession, pkceKeys,
  type PKCESession, type PKCEStorage,
} from "./pkce.ts";
import type {
  AccountDeletionResult, ActiveTermView, CaptchaAnswer, CaptchaChallenge, CaptchaKind, ConsentChallengeView,
  FederationProviderView, ForgotPasswordInput, IAMClientOptions,
  LoginDelivery, MfaEnrollment, MfaStatusView, OAuthGrantView, PersonalDataExport, PublicTenantConfig,
  RegisterInput, ResendVerificationInput, WebAuthnCeremony, WebAuthnCredentialInfo,
} from "./types.ts";

// 答案传输形态共用一个映射：kind 由服务端挑战记录决定，不进请求体。
function captchaBody(captcha?: CaptchaAnswer) {
  return {
    captcha_id: captcha?.id,
    captcha_answer: captcha?.text,
    captcha_x: captcha?.x,
    captcha_y: captcha?.y,
    captcha_points: captcha?.points,
    captcha_angle: captcha?.angle,
  };
}

export class IAMClient {
  private readonly options: IAMClientOptions;
  readonly baseURL: string;
  readonly tenantID: string;
  private readonly clientID: string;
  private readonly redirectURI: string;
  private readonly issuer: string;
  private readonly resource: string;
  private readonly scope: string;
  private readonly loginBase: string;
  private readonly pkce: PKCESession;
  private subject: string | null = null;

  constructor(options: IAMClientOptions) {
    this.options = options;
    this.baseURL = (options.baseURL || "").replace(/\/$/, "");
    this.tenantID = options.tenantID;
    this.clientID = options.clientID || "console";
    const defaultOrigin = typeof window !== "undefined" && window.location ? window.location.origin : "";
    this.redirectURI = options.redirectURI || (defaultOrigin ? defaultOrigin + "/" : "");
    const baseIssuer = (options.issuer || this.baseURL || defaultOrigin).replace(/\/$/, "");
    const domain = "/t/" + encodeURIComponent(this.tenantID);
    this.issuer = baseIssuer.endsWith(domain) ? baseIssuer : baseIssuer + domain;
    this.resource = options.resource || "iam-userinfo";
    this.scope = (options.scope || "openid profile").trim() || "openid profile";
    this.loginBase = (options.loginBase || "").replace(/\/$/, "");
    this.pkce = createPKCESession(
      pkceKeys(options.pkceOwner || "sdk-js"),
      options.pkceStorage || defaultPKCEStorage(),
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
   * 读取已合并的品牌。client_id 只作为查询键交给服务端，前端不合并任何内容；
   * 留空时行为与租户品牌端点完全一致。
   */
  getBranding(clientID?: string): Promise<Branding> {
    const id = (clientID ?? "").trim();
    const query = id ? `?client_id=${encodeURIComponent(id)}` : "";
    return this.request<Branding>(
      `/api/v1/public/tenants/${encodeURIComponent(this.tenantID)}/branding${query}`,
    );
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

  getCaptcha(kind: CaptchaKind): Promise<CaptchaChallenge> {
    return this.request<CaptchaChallenge>(`/api/v1/captcha?kind=${encodeURIComponent(kind)}`);
  }

  login(input: {
    identifier: string;
    password: string;
    captcha?: CaptchaAnswer;
    termsVersionIDs?: string[];
    /** SSO 关闭时的一次性授权绑定；必须与随后 /authorize 参数逐项一致。 */
    authorization?: Record<string, unknown>;
  }): Promise<LoginDelivery> {
    return this.request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({
        identifier: input.identifier,
        password: input.password,
        ...captchaBody(input.captcha),
        ...(input.termsVersionIDs?.length ? { terms_version_ids: input.termsVersionIDs } : {}),
        ...(input.authorization ? { authorization: input.authorization } : {}),
      }),
    });
  }

  ssoLogin(input: {
    identifier: string;
    password: string;
    captcha?: CaptchaAnswer;
    termsVersionIDs?: string[];
    authorization?: Record<string, unknown>;
  }): Promise<LoginDelivery> {
    // 与非 SSO login 完全一致：风控阈值命中后服务端要求 captcha，
    // SSO 分支若丢弃验证码会让用户输错几次密码后永久无法登录。
    return this.request("/api/v1/sso/login", {
      method: "POST",
      body: JSON.stringify({
        identifier: input.identifier,
        password: input.password,
        ...captchaBody(input.captcha),
        ...(input.termsVersionIDs?.length ? { terms_version_ids: input.termsVersionIDs } : {}),
        ...(input.authorization ? { authorization: input.authorization } : {}),
      }),
    });
  }

  register(input: RegisterInput): Promise<{ user_id: string }> {
    const { captcha, ...rest } = input;
    return this.request("/api/v1/auth/register", {
      method: "POST",
      body: JSON.stringify({ ...rest, ...captchaBody(captcha) }),
    });
  }

  forgotPassword(input: ForgotPasswordInput): Promise<{ message: string }> {
    return this.request("/api/v1/auth/forgot-password", {
      method: "POST",
      body: JSON.stringify({
        identifier: input.identifier,
        ...captchaBody(input.captcha),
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

  resendEmailVerification(input: ResendVerificationInput | string): Promise<{ message: string }> {
    const value = typeof input === "string" ? { identifier: input } : input;
    return this.request("/api/v1/auth/email-verification/resend", {
      method: "POST",
      body: JSON.stringify({ identifier: value.identifier, ...captchaBody(value.captcha) }),
    });
  }

  verifyMfa(code: string, mfaToken?: string): Promise<{ verified: boolean; authorization_url?: string }> {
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

  confirmMfa(code: string, mfaToken?: string, currentCode?: string): Promise<LoginDelivery> {
    return this.request("/api/v1/auth/mfa/confirm", {
      method: "POST",
      body: JSON.stringify({
        code,
        ...(mfaToken ? { mfa_token: mfaToken } : {}),
        ...(currentCode ? { current_code: currentCode } : {}),
      }),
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

  webAuthnLoginFinish(
    sessionID: string,
    credential: unknown,
    authorization?: Record<string, unknown>,
  ): Promise<{ user_id: string; authorization_url?: string }> {
    return this.request("/api/v1/webauthn/login/finish", {
      method: "POST",
      body: JSON.stringify({
        session_id: sessionID,
        credential,
        ...(authorization ? { authorization } : {}),
      }),
    });
  }

  /**
   * 从托管登录页当前 URL 的上游 PKCE 握手参数派生一次性授权绑定。
   * SSO 关闭或 prompt=login 重认证时随 login/webauthn 提交给服务端，使服务端能签发一次性 txn。
   */
  authorizationBinding(): Record<string, string> | undefined {
    const external = externalPKCEParams();
    if (!external || !this.clientID || !this.redirectURI) return undefined;
    return {
      client_id: this.clientID,
      redirect_uri: this.redirectURI,
      response_type: "code",
      scope: this.scope,
      state: external.state,
      nonce: external.nonce,
      code_challenge: external.challenge,
      code_challenge_method: "S256",
      resource: external.resource || this.resource,
    };
  }

  /**
   * 生成 OIDC RP-Initiated Logout（/oauth2/end_session）跳转 URL。
   */
  endSessionURL(input?: {
    idTokenHint?: string;
    postLogoutRedirectURI?: string;
    state?: string;
  }): string {
    const query = new URLSearchParams({ client_id: this.clientID });
    if (input?.idTokenHint) query.set("id_token_hint", input.idTokenHint);
    if (input?.postLogoutRedirectURI) query.set("post_logout_redirect_uri", input.postLogoutRedirectURI);
    if (input?.state) query.set("state", input.state);
    return `${this.issuer}/oauth2/end_session?${query.toString()}`;
  }

  /** 退出当前 SSO 会话。 */
  logout(allDevices = false): Promise<{ message: string }> {
    return this.request(allDevices ? "/api/v1/sso/logout-all" : "/api/v1/sso/logout", {
      method: "POST",
    });
  }

  /** 按 RFC 7009 向 /oauth2/revoke 撤销 access_token 或 refresh_token。 */
  async revoke(token: string, tokenTypeHint?: "access_token" | "refresh_token"): Promise<void> {
    if (!token) {
      throw new IAMError("token is required", "VALIDATION_ERROR");
    }
    const body = new URLSearchParams({
      token,
      client_id: this.clientID,
    });
    if (tokenTypeHint) body.set("token_type_hint", tokenTypeHint);
    await requestOAuth({
      url: `${this.issuer}/oauth2/revoke`,
      headers: { "Content-Type": "application/x-www-form-urlencoded", "X-Tenant-ID": this.tenantID },
      init: { method: "POST", body: body.toString() },
    });
  }

  // --- 自助密码、MFA 管理、授权同意、条款、联邦与 GDPR 端点 ---

  changePassword(currentPassword: string, newPassword: string): Promise<{ changed: boolean }> {
    return this.request("/api/v1/auth/password/change", {
      method: "POST",
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    });
  }

  getMfaStatus(): Promise<MfaStatusView> {
    return this.request<MfaStatusView>("/api/v1/auth/mfa/status");
  }

  disableMfa(code: string): Promise<{ disabled: boolean }> {
    return this.request("/api/v1/auth/mfa/disable", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  }

  regenerateRecoveryCodes(code: string): Promise<{ recovery_codes: string[] }> {
    return this.request("/api/v1/auth/mfa/recovery-codes/regenerate", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  }

  getConsentChallenge(token: string): Promise<ConsentChallengeView> {
    return this.request<ConsentChallengeView>(`/api/v1/consent/challenge?token=${encodeURIComponent(token)}`);
  }

  submitConsent(input: {
    token: string;
    approved: boolean;
    scopes?: string[];
  }): Promise<{ redirect_url: string }> {
    return this.request("/api/v1/consent/decision", {
      method: "POST",
      headers: { Accept: "application/json" },
      body: JSON.stringify({
        token: input.token,
        approved: input.approved,
        scopes: (input.scopes ?? []).join(" "),
      }),
    });
  }

  listGrants(): Promise<{ grants: OAuthGrantView[] }> {
    return this.request<{ grants: OAuthGrantView[] }>("/api/v1/me/grants");
  }

  revokeGrant(clientID: string): Promise<{ revoked: boolean }> {
    return this.request("/api/v1/me/grants/revoke", {
      method: "POST",
      body: JSON.stringify({ client_id: clientID }),
    });
  }

  getActiveTerms(): Promise<{ terms: ActiveTermView[] }> {
    return this.request<{ terms: ActiveTermView[] }>("/api/v1/terms/active");
  }

  acceptTerms(versionIDs: string[]): Promise<{ accepted: number }> {
    return this.request("/api/v1/terms/accept", {
      method: "POST",
      body: JSON.stringify({ version_ids: versionIDs }),
    });
  }

  listFederationProviders(): Promise<{ providers: FederationProviderView[] }> {
    return this.request<{ providers: FederationProviderView[] }>("/api/v1/federation/providers");
  }

  federationLoginURL(key: string, returnTo?: string): string {
    const query = returnTo ? `?return_to=${encodeURIComponent(returnTo)}` : "";
    return `${this.issuer}/api/v1/federation/${encodeURIComponent(key)}/login${query}`;
  }

  ldapLogin(key: string, username: string, password: string): Promise<LoginDelivery> {
    return this.request<LoginDelivery>(`/api/v1/federation/${encodeURIComponent(key)}/login`, {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
  }

  async exportMyData(format: "json" | "csv" = "json"): Promise<PersonalDataExport> {
    const headers = new Headers();
    headers.set("X-Tenant-ID", this.tenantID);
    const response = await requestRawResponse({
      url: `${this.baseURL}/api/v1/me/data-export?format=${encodeURIComponent(format)}`,
      headers,
      credentials: "include",
    });
    const disposition = response.headers.get("content-disposition") || "";
    const match = /filename="([^"]+)"/i.exec(disposition);
    return {
      filename: match?.[1] || `iam-personal-data.${format}`,
      contentType: response.headers.get("content-type") || (format === "csv" ? "text/csv" : "application/json"),
      blob: await response.blob(),
    };
  }

  requestAccountDeletion(): Promise<AccountDeletionResult> {
    return this.request<AccountDeletionResult>("/api/v1/me/deletion-request", {
      method: "POST",
      body: JSON.stringify({}),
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
      scope: this.scope,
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
    let response: Response;
    try {
      response = await fetch(`${this.issuer}/oauth2/par`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        credentials: "include",
        body: new URLSearchParams(params).toString(),
      });
    } catch (cause) {
      throw new IAMError("PAR 请求失败：认证服务不可达", "STATE_UNAVAILABLE", cause);
    }
    const body = await response.json().catch(() => null) as { request_uri?: string; error?: string } | null;
    if (!response.ok || !body?.request_uri) {
      const code = response.status === 429
        ? "TOO_MANY_REQUESTS"
        : response.status >= 500
          ? "STATE_UNAVAILABLE"
          : "VALIDATION_ERROR";
      throw new IAMError(
        `PAR 被拒绝：${body?.error || response.status}`,
        code, body, response.status,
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
   * `?error=` 是终态而非「没有回调」：授权请求已结束，必须先清掉一次性 PKCE 槽位
   * 再上抛错误，绝不重试同一个 code，也不留旧 verifier 给下一次登录。
   * state 不匹配或 PKCE 会话已被消费时抛 IAMError(INVALID_GRANT)。
   */
  async completeHostedLogin(search?: string): Promise<TokenSet> {
    const outcome = readAuthorizationCallback(search);
    if (outcome.kind === "error") {
      this.pkce.clear();
      throw authorizationCallbackFailure(outcome);
    }
    if (outcome.kind !== "code") throw new IAMError("授权回调缺少 code", "VALIDATION_ERROR");
    // state 校验 + verifier/nonce 取回由 PKCE 会话收口：一次性，绝不重放。
    const consumed = this.pkce.take(outcome.state);
    if (!consumed) {
      throw new IAMError("授权回调 state 不匹配或会话已过期", "INVALID_GRANT");
    }
    return this.exchangeCode({
      code: outcome.code, codeVerifier: consumed.verifier, nonce: consumed.nonce,
    });
  }

  /** 用 refresh token 轮换新 token（RFC 6749 refresh_token grant）。 */
  async refreshToken(refreshToken: string, requestID?: string, previousIDToken?: string): Promise<TokenSet> {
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
    if (tokens.id_token) {
      const claims = await verifyIDToken(tokens.id_token, this.issuer, this.clientID);
      if (this.subject !== null && claims.sub !== this.subject) throw new IAMError("ID Token subject changed", "INVALID_ID_TOKEN");
      if (previousIDToken) {
        // The original ID token may be expired now; its signature was checked
        // when stored. Only read its subject for continuity with the new token.
        let previous: { sub?: unknown };
        try {
          const payload = previousIDToken.split(".")[1];
          previous = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(payload.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0))));
        } catch { throw new IAMError("Invalid previous ID Token", "INVALID_ID_TOKEN"); }
        if (!previous || typeof previous.sub !== "string" || claims.sub !== previous.sub) throw new IAMError("ID Token subject changed", "INVALID_ID_TOKEN");
      }
      this.subject = claims.sub as string;
    }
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
    const claims = await verifyIDToken(tokens.id_token, this.issuer, input.clientID || this.clientID, nonce);
    this.subject = claims.sub as string;
    return tokens;
  }
}

/** 若当前 URL 带外部 PKCE 参数（托管登录页代理授权），返回之；Node 环境无 window 时返回 null。 */
function externalPKCEParams(): { state: string; nonce: string; challenge: string; resource: string } | null {
  if (typeof window === "undefined" || !window.location) return null;
  const q = new URLSearchParams(window.location.search);
  const state = q.get("state") || "";
  const nonce = q.get("nonce") || "";
  const challenge = q.get("code_challenge") || "";
  // 三个参数必须齐全才进入代理模式，避免半截参数破坏授权流程。
  return state && nonce && challenge ? { state, nonce, challenge, resource: q.get("resource") || "iam-userinfo" } : null;
}

/** 默认 PKCE 存储适配：浏览器使用 sessionStorage；Node/无 DOM 环境自动退回内存 Map。 */
function defaultPKCEStorage(): PKCEStorage {
  if (typeof sessionStorage !== "undefined") {
    return {
      get: (key) => sessionStorage.getItem(key),
      set: (key, value) => sessionStorage.setItem(key, value),
      remove: (key) => sessionStorage.removeItem(key),
    };
  }
  const mem = new Map<string, string>();
  return {
    get: (key) => mem.get(key) ?? null,
    set: (key, value) => { mem.set(key, value); },
    remove: (key) => { mem.delete(key); },
  };
}
