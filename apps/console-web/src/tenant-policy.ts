import { t } from "./i18n/index.ts";
// 租户策略的深模块：一个实例拥有一份服务端配置基准，
// 调用方只需「加载 → 改草稿 → 保存」。wire 映射、默认值、校验与
// 全量回传都在这里；auth / login 中未编辑的字段原样保留。

import type { CaptchaMode, PasswordPolicyDraft, TenantConfig } from "./tenant-config.ts";

export interface TenantPolicyPort {
  /** 读取当前租户配置；adapter 负责 Bearer / 租户头。 */
  load(): Promise<TenantConfig>;
  /** 全量回传配置；adapter 通过写模块执行，成功后返回服务端确认的配置。 */
  save(config: TenantConfig): Promise<TenantConfig>;
}

/** 一次保存同时提交 auth 与 password 两段策略，避免多个草稿各自维护基准。 */
export interface PolicyDraft {
  password: PasswordPolicyDraft;
  captchaMode: CaptchaMode;
  requireMfa: boolean;
  requireVerifiedEmail: boolean;
}

/** 下拉的选项与文案由模块提供；调用方不接触 wire 取值与合法集合。 */
export const CAPTCHA_MODE_OPTIONS: ReadonlyArray<{ value: CaptchaMode; label: string }> = [
  { value: "image", label: t("policies.captchaImage") },
  { value: "behavior", label: t("policies.captchaBehavior") },
];

const CAPTCHA_MODES = new Set<string>(CAPTCHA_MODE_OPTIONS.map((option) => option.value));
const DEFAULT_CAPTCHA_MODE: CaptchaMode = "image";

function captchaModeOf(auth: TenantConfig["auth"]): CaptchaMode {
  const value = auth?.captcha_mode;
  // wire 边界不可信：未知值归一为服务端默认，绝不把非法模式交给下拉。
  return typeof value === "string" && CAPTCHA_MODES.has(value) ? value : DEFAULT_CAPTCHA_MODE;
}

function requireMfaOf(auth: TenantConfig["auth"]): boolean {
  // wire 边界不可信：缺省或非布尔值一律按服务端默认（关闭）处理。
  return auth?.require_mfa === true;
}

function requireVerifiedEmailOf(auth: TenantConfig["auth"]): boolean {
  // 服务端默认是 true；只有显式 false 才关闭。
  return auth?.require_verified_email !== false;
}

function draftOf(config: TenantConfig): PolicyDraft {
  const policy = config.password;
  return {
    password: {
      minLength: policy.min_length,
      maxLength: policy.max_length,
      requireUpper: policy.require_upper,
      requireLower: policy.require_lower,
      requireDigit: policy.require_digit,
      requireSymbol: policy.require_symbol,
      checkLeaked: policy.check_leaked,
    },
    captchaMode: captchaModeOf(config.auth),
    requireMfa: requireMfaOf(config.auth),
    requireVerifiedEmail: requireVerifiedEmailOf(config.auth),
  };
}

function withDraft(base: TenantConfig, draft: PolicyDraft): TenantConfig {
  return {
    ...base,
    auth: {
      ...base.auth, captcha_mode: draft.captchaMode, require_mfa: draft.requireMfa,
      require_verified_email: draft.requireVerifiedEmail,
    },
    password: {
      ...base.password,
      min_length: draft.password.minLength,
      max_length: draft.password.maxLength,
      require_upper: draft.password.requireUpper,
      require_lower: draft.password.requireLower,
      require_digit: draft.password.requireDigit,
      require_symbol: draft.password.requireSymbol,
      check_leaked: draft.password.checkLeaked,
    },
  };
}

// 与后端 domain.Validate 的区间一致；只用于即时反馈，
// 服务端校验仍是拒绝非法配置的唯一权威。
function validate(draft: PolicyDraft): string | null {
  const password = draft.password;
  if (!Number.isInteger(password.minLength) || password.minLength < 4 || password.minLength > 64) {
    return t("policies.error.minRange");
  }
  if (!Number.isInteger(password.maxLength) || password.maxLength > 256) {
    return t("policies.error.maxRange");
  }
  if (password.maxLength < password.minLength) {
    return t("policies.error.maxBelowMin");
  }
  if (!CAPTCHA_MODES.has(draft.captchaMode)) return t("policies.error.captchaModeUnsupported");
  return null;
}

export interface TenantPolicyEditor {
  /** 加载并投影出可编辑草稿；重复调用以服务端最新配置为准。 */
  load(): Promise<PolicyDraft>;
  /** 提交草稿；返回服务端确认后的草稿，失败时加载基准不变。 */
  save(draft: PolicyDraft): Promise<PolicyDraft>;
}

export function createTenantPolicyModule(port: TenantPolicyPort): TenantPolicyEditor {
  let loaded: TenantConfig | null = null;

  return {
    async load() {
      loaded = await port.load();
      return draftOf(loaded);
    },
    async save(draft) {
      if (!loaded) throw new Error(t("policies.error.notLoaded"));
      const invalid = validate(draft);
      if (invalid) throw new Error(invalid);
      // 只有服务端确认后才替换基准，失败重试仍基于同一份原始配置。
      const saved = await port.save(withDraft(loaded, draft));
      loaded = saved;
      return draftOf(saved);
    },
  };
}
