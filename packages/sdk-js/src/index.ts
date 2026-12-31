// 浏览器端 IAM SDK 公共门面：只收口导出，不承载实现。
// 实现按 seam 分布：client=HTTP 端点适配，envelope/oauth/pkce/session=深模块，
// webauthn=浏览器认证器适配，types=共享 wire 契约。

export type {
  AccountDeletionResult, ActiveTermView, Branding, CaptchaAnswer, CaptchaBehaviorType, CaptchaChallenge, CaptchaKind,
  ConsentChallengeView, ConsentScopeView, FederationProviderView,
  ForgotPasswordInput, IAMClientOptions, LoginDelivery, MfaEnrollment, MfaStatusView,
  OAuthGrantView, PersonalDataExport, PublicTenantConfig, RegisterInput, ResendVerificationInput,
  WebAuthnCeremony, WebAuthnCredentialInfo,
} from "./types.ts";

export { IAMClient } from "./client.ts";

export { IAMError, readIAMError, requestEnvelope, requestRawResponse } from "./envelope.ts";
export type { IAMErrorView } from "./envelope.ts";

// 错误码词汇表：code 语义的唯一 owner。四个生产者与三个消费者共用同一份判定。
export {
  IAM_ERROR_CODES,
  errorClassOf,
  isAuthenticationFailure,
  isCredentialFailure,
  publicTextClass,
} from "./error-code.ts";
export type {
  IAMErrorCode,
  KnownIAMErrorCode,
  IAMErrorClass,
  PublicTextClass,
} from "./error-code.ts";

export { verifyIDToken } from "./oauth.ts";
export type { TokenSet } from "./oauth.ts";

// 托管登录页握手契约：应用接进来的唯一入口，不再各抄一份参数拼装。
export {
  HOSTED_LOGIN_KEYS, HOSTED_LOGIN_PATH, OPTIONAL_HOSTED_LOGIN_KEY,
  hostedLoginURL, hostedPageURL, validateLoginBase,
} from "./hosted-login.ts";
export type {
  HostedLoginConfig, HostedLoginErrorCode, HostedLoginPKCE, HostedPageConfig, HostedPageErrorCode, LoginBaseErrorCode,
} from "./hosted-login.ts";

// 授权回调终态：成功 / 失败 / 非回调三态的唯一判定，失败也必须是终态。
export {
  authorizationCallbackFailure, readAuthorizationCallback,
} from "./callback.ts";
export type {
  AuthorizationCallback, AuthorizationCallbackError, AuthorizationCallbackSuccess,
} from "./callback.ts";

export {
  base64url, challengeFor, createPKCE, createPKCESession, pkceKeys,
} from "./pkce.ts";
export type {
  PKCE, PKCEKeys, PKCESession, PKCEStorage,
} from "./pkce.ts";

// token 自动刷新深模块（刷新算法 + 并发单飞 + 401 重试）；app 注入存储与重登回调。
export { TokenSession, mergeTokenSet } from "./session.ts";
export type { TokenSnapshot, TokenStore, TokenSessionOptions } from "./session.ts";

export { createPasskey, getPasskey } from "./webauthn.ts";
