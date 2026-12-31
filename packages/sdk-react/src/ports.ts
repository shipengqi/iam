// C4 内部 port 与共享类型。
// 约束：本文件只有类型，不含任何运行时 import（Node 22 类型剥离后为空模块）。

import type { CaptchaAnswer } from "@iam/sdk-js";
import type { MessageKey } from "./messages.ts";

/** 验证码答案与 sdk-js wire 类型是同一个定义：字段增删由编译器贯通，不存在搬运桥。 */
export type CaptchaRef = CaptchaAnswer;

/**
 * 领域意图：页面唯一需要构造的输入。sso 由页面按 config.auth.sso_enabled 声明。
 * 验证码出现在所有未认证入口：登录由服务端风险判定驱动，高风险入口始终要求。
 * 页面只按服务端返回的 kinds 渲染，不预判是否需要。
 */
export type AuthIntent =
  | { kind: "login"; identifier: string; password: string; captcha?: CaptchaRef; sso: boolean; tenantID?: string; termsVersionIDs?: string[] }
  | { kind: "ldapLogin"; providerKey: string; username: string; password: string; tenantID?: string }
  | { kind: "forgotPassword"; identifier: string; captcha?: CaptchaRef }
  | { kind: "resetPassword"; token: string; password: string; confirm: string }
  | { kind: "verifyEmail"; token: string }
  | { kind: "resendVerification"; identifier: string; captcha?: CaptchaRef }
  | { kind: "register"; phone?: string; email?: string; displayName?: string; password: string; termsVersionIDs?: string[]; captcha?: CaptchaRef }
  | { kind: "mfa"; code: string }
  | { kind: "mfaEnroll" }
  | { kind: "mfaConfirm"; code: string }
  | { kind: "passkeyLogin"; identifier: string }
  | { kind: "passkeyRegister" }
  | { kind: "passkeyRemove"; credentialID: string };

/** 结果去向：module 在成功后执行，页面不再自己跳转或刷新。 */
export type Destination =
  | { type: "authorize" }
  | { type: "screen"; screen: "sent" | "done" | "enroll" }
  | { type: "refresh-credentials" };

/** needs_mfa 挑战态：pending challenge 由 module 持有，页面不接触。 */
export interface MfaChallenge {
  token: string;
  origin: "login" | "ssoLogin";
  /** login=验证已有因子；enroll=首登绑定或恢复码重绑。 */
  purpose: "login" | "enroll";
  availableFactors: string[];
}

/**
 * 登录交付结果：归一化器直接产出页面消费的 MfaChallenge，状态机不再重推
 * purpose / availableFactors。authorization_url 是同一响应的旁路，不属于挑战。
 */
export interface LoginOutcome {
  challenge: MfaChallenge | null;
  authorizationURL?: string;
}

/** 未认证失败的唯一对外形状：机器码 + 安全文案 key，不含服务端原文。 */
export interface AuthFailure {
  code: string;
  key: MessageKey;
}

export type AuthResult =
  | { status: "success"; destination: Destination }
  | { status: "mfa-required"; challenge: MfaChallenge }
  | { status: "captcha-required"; kinds: Array<"image" | "behavior"> }
  | { status: "failed"; error: AuthFailure }
  /**
   * 已有提交在途：本次调用被丢弃，未触碰 IO，也未改写 state。
   * 只在 UI 防抖失效（连点、回车+点击并发）时出现，调用方无需处理。
   */
  | { status: "ignored" };

export interface WebAuthnCredentialView {
  credential_id: string;
  sign_count: number;
  transports?: string[];
}

/** 成功态屏由 module 持有，页面只读；reset() 清屏。 */
export type SuccessScreen = "sent" | "done" | "enroll" | null;

export interface MfaEnrollmentView {
  secret: string;
  provision_uri?: string;
  recovery_codes?: string[];
}

/**
 * 对内可见状态。快照不可变：module 每次写入都换新对象并通过 subscribe 通知，
 * 绑定层（React）用引用比较判定是否重渲染，因此调用方不得就地改写字段。
 */
export interface AuthState {
  busy: boolean;
  error: AuthFailure | null;
  challenge: MfaChallenge | null;
  credentials: WebAuthnCredentialView[];
  screen: SuccessScreen;
  /** SSO 关闭时服务端返回的一次性授权 URL；存在则优先于本地 PKCE 生成。 */
  authorizationURL: string | null;
  enrollment: MfaEnrollmentView | null;
}

/**
 * MFA 验证结果。归一化器把传输形态收敛为两种结果：
 * - `{ok:true}`：验证通过；
 * - `{ok:false, code, challenge}`：服务端重签的新挑战。purpose=login 时续试，
 *   purpose=enroll 时是恢复码/首次绑定驱动的受限重绑，页面据此切换；
 * - `{ok:false, code}`：挑战已作废（次数用尽）或跨租户，必须回到重新输密码。
 *
 * 相对有效期 expires_in 由服务端权威执行，客户端 interface 不保留副本。
 */
export type MfaVerifyResult =
  | { ok: true; authorizationURL?: string }
  | { ok: false; challenge?: MfaChallenge; code: string };

/** passkey ceremony 种类；浏览器 adapter 据此择一调用 createPasskey / getPasskey。 */
export type PasskeyCeremony = "create" | "get";

/** 最小浏览器副作用 seam：生产 adapter = BrowserAuthEffects；测试 adapter = MemoryAuthEffects。 */
export interface AuthEffects {
  assign(url: string): void;
  navigate(screen: "mfa" | "login" | "verify-email"): void;
  passkey(options: Record<string, unknown>, kind: PasskeyCeremony): Promise<Record<string, unknown>>;
}

/** 租户发现由宿主启用；仅通知已读取安全策略的租户。 */
export interface AuthTransactionOptions {
  onTenantResolved?: (tenantID: string) => void;
}

/** 唯一外部 seam。 */
export interface AuthTransaction {
  submit(intent: AuthIntent): Promise<AuthResult>;
  /**
   * 外部 IdP 回调回到托管登录页后，按当前 URL 的握手参数继续 OIDC 授权。
   * 与登录成功后的授权跳转共用同一 PAR/PKCE 路径；已有提交在途时返回 ignored。
   */
  continueAuthorization(): Promise<AuthResult>;
  readonly state: AuthState;
  /**
   * 订阅状态变更：module 在每次快照替换后同步通知（无实际变化不通知），
   * 返回退订函数。React 绑定用它接 useSyncExternalStore，其他宿主可自带监听。
   */
  subscribe(listener: () => void): () => void;
  refreshCredentials(): Promise<void>;
  /** 宿主路由绑定；同一页面重复进入是幂等的。 */
  enterScreen(screen: string): void;
  /** 清除视图并废弃迟到结果；在途提交结束前仍保持 busy。 */
  reset(): void;
}
