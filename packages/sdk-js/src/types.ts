// 公共 wire 类型：仅描述契约，不含实现。入口门面与内部模块共用同一份定义。

import type { PKCEStorage } from "./pkce.ts";

export type { Branding } from "@iam/ui";

/** 验证码种类：服务端签发时固化，请求体不指定。 */
export type CaptchaKind = "image" | "behavior";

/** 行为验证码子类型；缺省按 click 处理，兼容旧挑战。 */
export type CaptchaBehaviorType = "click" | "slide" | "rotate";

/** 页面与 SDK 之间传递的验证码答案；校验方式只由服务端挑战记录决定。 */
export interface CaptchaAnswer {
  id: string;
  text?: string;
  x?: number;
  y?: number;
  /** click 多点有序答案；为空时服务端兼容旧的单坐标 x/y。 */
  points?: Array<{ x: number; y: number }>;
  /** rotate 答案：顺时针 0-359 度。 */
  angle?: number;
}

export interface ForgotPasswordInput {
  identifier: string;
  captcha?: CaptchaAnswer;
}

export interface RegisterInput {
  phone?: string;
  email?: string;
  password: string;
  display_name?: string;
  terms_version_ids?: string[];
  captcha?: CaptchaAnswer;
}

export interface ResendVerificationInput {
  identifier: string;
  captcha?: CaptchaAnswer;
}

export interface PublicTenantConfig {
  auth: {
    sso_enabled: boolean;
    allow_register: boolean;
    captcha_image_enabled: boolean;
    captcha_behavior_enabled: boolean;
    require_mfa?: boolean;
  };
  password: {
    min_length: number;
    max_length: number;
    require_upper: boolean;
    require_lower: boolean;
    require_digit: boolean;
    require_symbol: boolean;
  };
  login: { max_failures: number };
}

export interface CaptchaChallenge {
  id: string;
  kind: CaptchaKind;
  behavior?: CaptchaBehaviorType;
  data?: string;
  image?: string;
  thumb?: string;
  prompt?: string;
  /** behavior 主图画布尺寸；前端按比例换算坐标。 */
  width?: number;
  height?: number;
  /** slide 拼图行；用户提交的 y 固定为它。 */
  tile_y?: number;
  expires_in: number;
}

export interface WebAuthnCeremony {
  session_id: string;
  options: Record<string, any>;
}

export interface WebAuthnCredentialInfo {
  credential_id: string;
  transports?: string[];
  sign_count: number;
}

export interface MfaEnrollment {
  secret: string;
  provision_uri: string;
  recovery_codes: string[];
}

/** login / ssoLogin 成功交付；SSO 关闭时服务端返回一次性授权 URL。 */
export interface LoginDelivery {
  user_id: string;
  expires_at?: string;
  authorization_url?: string;
  expires_in?: number;
}

export interface IAMClientOptions {
  resource?: string;
  /** 自定义授权 scope，缺省为 "openid profile"。 */
  scope?: string;
  baseURL?: string;
  tenantID: string;
  clientID?: string;
  redirectURI?: string;
  issuer?: string;
  /**
   * 托管登录页根地址（部署配置）。只有调用 hostedLoginURL() / completeHostedLogin()
   * 时需要；绝不接受来自 URL query 的值。
   */
  loginBase?: string;
  /** PKCE 存储命名空间；同源多应用必须各用不同 owner。 */
  pkceOwner?: string;
  /** 直接模式的存储适配；默认浏览器 sessionStorage（Node 环境自动降级为内存存储）。 */
  pkceStorage?: PKCEStorage;
}

export interface ConsentScopeView {
  code: string;
  name?: string;
  description?: string;
  risk_level?: string;
}

export interface ConsentChallengeView {
  txn: string;
  client_id: string;
  client_name?: string;
  resource?: string;
  scopes: ConsentScopeView[];
  approved?: string[];
}

export interface OAuthGrantView {
  id: string;
  client_id: string;
  client_name?: string;
  resource?: string;
  scopes: string[];
  created_at?: string;
  updated_at?: string;
}

export interface ActiveTermView {
  id: string;
  slug: string;
  title: string;
  version: string;
  content: string;
  required: boolean;
}

export interface FederationProviderView {
  key: string;
  name: string;
  type: string;
}

export interface MfaStatusView {
  totp_enabled: boolean;
  totp_pending: boolean;
  recovery_codes_remaining: number;
  mfa_required: boolean;
}

export interface DeletionRequestView {
  id?: string;
  status: string;
  requested_at?: string;
  purge_after?: string;
}
