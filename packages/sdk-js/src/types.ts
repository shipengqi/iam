// 公共 wire 类型：仅描述契约，不含实现。入口门面与内部模块共用同一份定义。

import type { PKCEStorage } from "./pkce.ts";

export type { Branding } from "@iam/ui";

export type CaptchaMode = "image" | "behavior";

/** 行为验证码子类型；缺省按 click 处理，兼容旧挑战。 */
export type CaptchaBehaviorType = "click" | "slide" | "rotate";

/** 页面与 SDK 之间传递的验证码答案；服务端按租户配置决定校验方式。 */
export interface CaptchaAnswer {
  id: string;
  mode: CaptchaMode;
  text?: string;
  x?: number;
  y?: number;
  /** rotate 答案：顺时针 0-359 度。 */
  angle?: number;
}

export interface ForgotPasswordInput {
  identifier: string;
  captcha?: CaptchaAnswer;
}

export interface PublicTenantConfig {
  auth: {
    sso_enabled: boolean;
    allow_register: boolean;
    captcha_mode: CaptchaMode;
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
  login: { captcha_after: number; max_failures: number };
}

export interface CaptchaChallenge {
  id: string;
  mode: CaptchaMode;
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

/** 集中鉴权决策结果（auth-service 为唯一决策点）。 */
export interface IntrospectDecision {
  allowed: boolean;
  user_id: string;
  tenant_id: string;
  roles: string[];
  policy_version: number;
}

export interface IAMClientOptions {
  resource?: string;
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
  /** 直接模式的存储适配；默认浏览器 sessionStorage。 */
  pkceStorage?: PKCEStorage;
}
