import { t } from "./i18n/index.ts";
import type { MessageKey } from "./i18n/messages.ts";
// 租户策略的深模块：一个实例拥有一份服务端配置基准，
// 调用方只需「加载 → 改草稿 → 保存」。wire 映射、默认值、校验与
// 全量回传都在这里；未编辑字段原样保留。

import { MFA_FACTORS, type MfaFactor } from "./tenant-config.ts";
import type {
  AuthPolicyDraft,
  CaptchaBehaviorType,
  CaptchaImageDifficulty,
  LoginPolicyDraft,
  PasswordPolicyDraft,
  TenantConfig,
} from "./tenant-config.ts";

export interface TenantPolicyPort {
  /** 读取当前租户配置；adapter 负责 Bearer / 租户头。 */
  load(): Promise<TenantConfig>;
  /** 全量回传配置；adapter 通过写模块执行，成功后返回服务端确认的配置。 */
  save(config: TenantConfig): Promise<TenantConfig>;
}

/** 高级声明的编辑态：保留用户原始 JSON 文本，未编辑时原样回传服务端基准。 */
export interface AdvancedPolicyDraft {
  featuresJSON: string;
  customClaimsJSON: string;
}

/** 一次保存同时提交 auth / password / login 三段策略，避免多个草稿各自维护基准。 */
export interface PolicyDraft {
  password: PasswordPolicyDraft;
  auth: AuthPolicyDraft;
  login: LoginPolicyDraft;
  advanced: AdvancedPolicyDraft;
}

/** 下拉的选项与文案由模块提供；只存 key，渲染时按当前语言翻译。 */
export const CAPTCHA_BEHAVIOR_OPTIONS: ReadonlyArray<{ value: CaptchaBehaviorType; labelKey: MessageKey }> = [
  { value: "click", labelKey: "policies.captchaBehaviorClick" },
  { value: "slide", labelKey: "policies.captchaBehaviorSlide" },
  { value: "rotate", labelKey: "policies.captchaBehaviorRotate" },
];

export const CAPTCHA_DIFFICULTY_OPTIONS: ReadonlyArray<{ value: CaptchaImageDifficulty; labelKey: MessageKey }> = [
  { value: "low", labelKey: "policies.captchaDifficultyLow" },
  { value: "medium", labelKey: "policies.captchaDifficultyMedium" },
  { value: "high", labelKey: "policies.captchaDifficultyHigh" },
];

const CAPTCHA_BEHAVIORS = new Set<string>(CAPTCHA_BEHAVIOR_OPTIONS.map((option) => option.value));
const CAPTCHA_DIFFICULTIES = new Set<string>(CAPTCHA_DIFFICULTY_OPTIONS.map((option) => option.value));
const DEFAULT_CAPTCHA_BEHAVIOR: CaptchaBehaviorType = "click";
const DEFAULT_CAPTCHA_DIFFICULTY: CaptchaImageDifficulty = "low";

// 与服务端 domain.DefaultTenantConfig 一致。wire 边界不可信，
// 缺字段或类型不对时一律按服务端默认值处理。
const DEFAULTS = {
  ssoSessionTtl: 43200,
  captchaTtlSeconds: 300,
  accessTtlSeconds: 900,
  refreshTtlSeconds: 604800,
  resetTokenTtlMinutes: 15,
  behaviorCaptchaAfter: 3,
  maxFailures: 5,
  lockMinutes: 15,
  backoffFactor: 2,
  mfaChallengeTtlSeconds: 300,
  mfaChallengeMaxAttempts: 5,
  historyCount: 5,
  maxSessions: 0,
  idleTimeoutMinutes: 0,
  absoluteTimeoutMinutes: 0,
} as const;

/** 后端各字段的合法区间；与服务端 domain.Validate 保持一致。 */
export const POLICY_RANGES = {
  behaviorCaptchaAfter: [0, 20],
  maxFailures: [1, 50],
  lockMinutes: [1, 1440],
  backoffFactor: [1, 10],
  mfaChallengeTtlSeconds: [60, 1800],
  mfaChallengeMaxAttempts: [1, 10],
  resetTokenTtlMinutes: [5, 1440],
  historyCount: [0, 24],
  maxSessions: [0, 100],
  idleTimeoutMinutes: [0, 10080],
  absoluteTimeoutMinutes: [0, 43200],
  ssoSessionTtl: [300, 604800],
  captchaTtlSeconds: [60, 600],
  // 与 domain.TokenPolicy 的区间一致；refresh 下限 600 正好是 access 下限的两倍。
  accessTtlSeconds: [300, 3600],
  refreshTtlSeconds: [600, 2592000],
} as const satisfies Record<string, readonly [number, number]>;

// 与 domain.TenantConfig.Validate 的保留声明一致；这里是提前反馈，服务端仍是权威。
const RESERVED_CLAIMS = new Set([
  "iss", "sub", "aud", "exp", "iat", "jti", "sid", "tid",
  "org_id", "pv", "roles", "tenant_id", "custom",
]);

type Parsed<T> = { value?: T; error: string | null };

function jsonObject(raw: string, invalidMessage: string): Parsed<Record<string, unknown>> {
  if (!raw.trim()) return { error: null };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { error: invalidMessage };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { error: invalidMessage };
  }
  return { value: parsed as Record<string, unknown>, error: null };
}

function parseFeatures(raw: string): Parsed<Record<string, boolean>> {
  const object = jsonObject(raw, t("policies.error.featuresJSONInvalid"));
  if (object.error || !object.value) return { error: object.error };
  const value: Record<string, boolean> = {};
  for (const [key, entry] of Object.entries(object.value)) {
    if (!key.trim() || key.length > 64) return { error: t("policies.error.featuresKeyInvalid") };
    if (typeof entry !== "boolean") return { error: t("policies.error.featuresValueInvalid") };
    value[key] = entry;
  }
  return { value, error: null };
}

function parseClaims(raw: string): Parsed<Record<string, string>> {
  const object = jsonObject(raw, t("policies.error.claimsJSONInvalid"));
  if (object.error || !object.value) return { error: object.error };
  const value: Record<string, string> = {};
  for (const [key, entry] of Object.entries(object.value)) {
    const normalized = key.trim().toLowerCase();
    if (!normalized || normalized.length > 64) return { error: t("policies.error.claimsKeyInvalid") };
    if (RESERVED_CLAIMS.has(normalized)) return { error: t("policies.error.claimsKeyReserved") };
    if (typeof entry !== "string") return { error: t("policies.error.claimsValueInvalid") };
    value[key] = entry;
  }
  return { value, error: null };
}

/**
 * 自定义声明的 token 预览。
 *
 * 这个字段的真实效果发生在 token 里（且嵌在 custom 之下），页面上原本
 * 完全不可见，所以「填了有什么用」只能靠猜。预览把结果直接摆出来：
 * 合法则给出将来 token 中的片段，非法则明确「保存会被拒绝」。
 */
export type ClaimsPreview =
  | { kind: "empty" }
  | { kind: "invalid" }
  | { kind: "ready"; json: string };

export function previewCustomClaims(raw: string): ClaimsPreview {
  if (!raw.trim()) return { kind: "empty" };
  const claims = parseClaims(raw).value;
  if (!claims) return { kind: "invalid" };
  // {} 会被序列化成空对象，token 里不会出现 custom，按「未配置」处理。
  if (Object.keys(claims).length === 0) return { kind: "empty" };
  return { kind: "ready", json: JSON.stringify({ custom: claims }, null, 2) };
}

function serialized(raw: unknown): string {
  return JSON.stringify(raw ?? {}, null, 2);
}

function intOr(value: unknown, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) ? Math.trunc(value) : fallback;
}

function enumOf<T extends string>(value: unknown, allowed: Set<string>, fallback: T): T {
  return typeof value === "string" && allowed.has(value) ? (value as T) : fallback;
}

function captchaBehaviorOf(auth: TenantConfig["auth"]): CaptchaBehaviorType {
  return enumOf(auth?.captcha_behavior_type, CAPTCHA_BEHAVIORS, DEFAULT_CAPTCHA_BEHAVIOR);
}

function captchaDifficultyOf(auth: TenantConfig["auth"]): CaptchaImageDifficulty {
  return enumOf(auth?.captcha_image_difficulty, CAPTCHA_DIFFICULTIES, DEFAULT_CAPTCHA_DIFFICULTY);
}

/** 白名单归一：空值按服务端默认补齐，未知因子丢弃，至少保留一个。 */
function mfaMethodsOf(auth: TenantConfig["auth"]): MfaFactor[] {
  const raw = auth?.allowed_mfa_methods;
  if (!Array.isArray(raw)) return [...MFA_FACTORS];
  const cleaned = MFA_FACTORS.filter((factor) => raw.includes(factor));
  return cleaned.length ? cleaned : [...MFA_FACTORS];
}

// 布尔策略的服务端默认值各不相同，因此逐个声明「缺省时算开还是关」。
function boolOf(value: unknown, defaultWhenUnset: boolean): boolean {
  return typeof value === "boolean" ? value : defaultWhenUnset;
}

function draftOf(config: TenantConfig): PolicyDraft {
  const policy = config.password;
  const auth = config.auth ?? {};
  const login = config.login ?? {};
  return {
    password: {
      minLength: policy.min_length,
      maxLength: policy.max_length,
      requireUpper: policy.require_upper,
      requireLower: policy.require_lower,
      requireDigit: policy.require_digit,
      requireSymbol: policy.require_symbol,
      checkLeaked: policy.check_leaked,
      historyCount: intOr(policy.history_count, DEFAULTS.historyCount),
      resetTokenTtlMinutes: intOr(policy.reset_token_ttl_minutes, DEFAULTS.resetTokenTtlMinutes),
    },
    auth: {
      // false 是明确关闭，不能当作缺字段回填；缺省值取服务端默认。
      captchaImageEnabled: boolOf(auth.captcha_image_enabled, false),
      captchaBehaviorEnabled: boolOf(auth.captcha_behavior_enabled, true),
      captchaBehaviorType: captchaBehaviorOf(config.auth),
      captchaImageDifficulty: captchaDifficultyOf(config.auth),
      captchaTtlSeconds: intOr(auth.captcha_ttl_seconds, DEFAULTS.captchaTtlSeconds),
      requireMfa: boolOf(auth.require_mfa, false),
      requireVerifiedEmail: boolOf(auth.require_verified_email, true),
      consentRequired: boolOf(auth.consent_required, false),
      requirePar: boolOf(auth.require_pushed_authorization_requests, true),
      ssoEnabled: boolOf(auth.sso_enabled, true),
      ssoSessionTtl: intOr(auth.sso_session_ttl, DEFAULTS.ssoSessionTtl),
      allowRegister: boolOf(auth.allow_register, true),
      allowedMfaMethods: mfaMethodsOf(auth),
      // 旧后端没有 token 段：缺字段按服务端安全基线补齐，不把 0 当有效配置。
      token: {
        accessTtlSeconds: intOr(auth.token?.access_ttl_seconds, DEFAULTS.accessTtlSeconds),
        refreshTtlSeconds: intOr(auth.token?.refresh_ttl_seconds, DEFAULTS.refreshTtlSeconds),
      },
    },
    login: {
      // 0 是有意义的「关闭该规则」，不能被当成缺省值回填。
      behaviorCaptchaAfter: Math.max(0, intOr(login.behavior_captcha_after, DEFAULTS.behaviorCaptchaAfter)),
      maxFailures: intOr(login.max_failures, DEFAULTS.maxFailures),
      lockMinutes: intOr(login.lock_minutes, DEFAULTS.lockMinutes),
      backoffFactor: intOr(login.backoff_factor, DEFAULTS.backoffFactor),
      mfaChallengeTtlSeconds: intOr(login.mfa_challenge_ttl_seconds, DEFAULTS.mfaChallengeTtlSeconds),
      mfaChallengeMaxAttempts: intOr(login.mfa_challenge_max_attempts, DEFAULTS.mfaChallengeMaxAttempts),
      maxSessions: Math.max(0, intOr(login.max_sessions, DEFAULTS.maxSessions)),
      idleTimeoutMinutes: Math.max(0, intOr(login.idle_timeout_minutes, DEFAULTS.idleTimeoutMinutes)),
      absoluteTimeoutMinutes: Math.max(0, intOr(login.absolute_timeout_minutes, DEFAULTS.absoluteTimeoutMinutes)),
    },
    advanced: {
      featuresJSON: serialized(auth.features),
      customClaimsJSON: serialized(auth.custom_claims),
    },
  };
}

function withDraft(base: TenantConfig, draft: PolicyDraft): TenantConfig {
  const features = parseFeatures(draft.advanced?.featuresJSON ?? "").value;
  const claims = parseClaims(draft.advanced?.customClaimsJSON ?? "").value;
  const [thresholdMin, thresholdMax] = POLICY_RANGES.behaviorCaptchaAfter;
  const threshold = draft.login.behaviorCaptchaAfter;
  // 行为关闭时阈值输入框不可见，存量越界值无法在界面修改；它也不参与运行，
  // 回传前归一为 0，避免整个策略保存被服务端区间校验拒绝。
  const usableThreshold = draft.auth.captchaBehaviorEnabled ||
    (Number.isInteger(threshold) && threshold >= thresholdMin && threshold <= thresholdMax);
  return {
    ...base,
    auth: {
      ...base.auth,
      features: features ?? {},
      custom_claims: claims ?? {},
      captcha_image_enabled: draft.auth.captchaImageEnabled,
      captcha_behavior_enabled: draft.auth.captchaBehaviorEnabled,
      captcha_behavior_type: draft.auth.captchaBehaviorType,
      captcha_image_difficulty: draft.auth.captchaImageDifficulty,
      captcha_ttl_seconds: draft.auth.captchaTtlSeconds,
      require_mfa: draft.auth.requireMfa,
      require_verified_email: draft.auth.requireVerifiedEmail,
      consent_required: draft.auth.consentRequired ?? false,
      require_pushed_authorization_requests: draft.auth.requirePar ?? true,
      sso_enabled: draft.auth.ssoEnabled,
      sso_session_ttl: draft.auth.ssoSessionTtl,
      allow_register: draft.auth.allowRegister,
      allowed_mfa_methods: [...draft.auth.allowedMfaMethods],
      // 保留 token 段里未建模的键（wire 契约会拒绝未知键，这里仅对历史配置宽容）。
      token: {
        ...(base.auth.token ?? {}),
        access_ttl_seconds: draft.auth.token?.accessTtlSeconds ?? DEFAULTS.accessTtlSeconds,
        refresh_ttl_seconds: draft.auth.token?.refreshTtlSeconds ?? DEFAULTS.refreshTtlSeconds,
      },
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
      history_count: draft.password.historyCount ?? DEFAULTS.historyCount,
      reset_token_ttl_minutes: draft.password.resetTokenTtlMinutes,
    },
    login: {
      ...base.login,
      behavior_captcha_after: usableThreshold ? threshold : 0,
      max_failures: draft.login.maxFailures,
      lock_minutes: draft.login.lockMinutes,
      backoff_factor: draft.login.backoffFactor,
      mfa_challenge_ttl_seconds: draft.login.mfaChallengeTtlSeconds,
      mfa_challenge_max_attempts: draft.login.mfaChallengeMaxAttempts,
      max_sessions: draft.login.maxSessions ?? DEFAULTS.maxSessions,
      idle_timeout_minutes: draft.login.idleTimeoutMinutes ?? DEFAULTS.idleTimeoutMinutes,
      absolute_timeout_minutes: draft.login.absoluteTimeoutMinutes ?? DEFAULTS.absoluteTimeoutMinutes,
    },
  };
}

/** 区间校验的共用实现：非整数与越界都拒绝，错误文案按字段给出。 */
function inRange(value: number, [min, max]: readonly [number, number], message: string): string | null {
  if (!Number.isInteger(value) || value < min || value > max) return message;
  return null;
}

// 与后端 domain.Validate 的区间一致；只用于即时反馈，
// 服务端校验仍是拒绝非法配置的唯一权威。
export function validate(draft: PolicyDraft): string | null {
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
  if (!CAPTCHA_BEHAVIORS.has(draft.auth.captchaBehaviorType)) return t("policies.error.captchaBehaviorUnsupported");
  if (!CAPTCHA_DIFFICULTIES.has(draft.auth.captchaImageDifficulty)) return t("policies.error.captchaDifficultyUnsupported");
  if (!Array.isArray(draft.auth.allowedMfaMethods) || draft.auth.allowedMfaMethods.length === 0) {
    return t("policies.error.mfaMethodsEmpty");
  }
  if (draft.auth.allowedMfaMethods.some((method) => !MFA_FACTORS.includes(method))) {
    return t("policies.error.mfaMethodsUnsupported");
  }
  // 行为关闭时阈值输入框隐藏；不校验用户看不到的字段，保存时由 withDraft 归一。
  if (draft.auth.captchaBehaviorEnabled) {
    const invalid = inRange(draft.login.behaviorCaptchaAfter, POLICY_RANGES.behaviorCaptchaAfter,
      t("policies.error.behaviorCaptchaAfterRange"));
    if (invalid) return invalid;
  }

  const checks: Array<[number, readonly [number, number], string]> = [
    [password.resetTokenTtlMinutes, POLICY_RANGES.resetTokenTtlMinutes, t("policies.error.resetTtlRange")],
    [password.historyCount ?? DEFAULTS.historyCount, POLICY_RANGES.historyCount, "history_count must be 0-24"],
    [draft.auth.ssoSessionTtl, POLICY_RANGES.ssoSessionTtl, t("policies.error.ssoTtlRange")],
    [draft.auth.captchaTtlSeconds, POLICY_RANGES.captchaTtlSeconds, t("policies.error.captchaTtlRange")],
    [draft.auth.token?.accessTtlSeconds ?? DEFAULTS.accessTtlSeconds, POLICY_RANGES.accessTtlSeconds, t("policies.error.accessTtlRange")],
    [draft.auth.token?.refreshTtlSeconds ?? DEFAULTS.refreshTtlSeconds, POLICY_RANGES.refreshTtlSeconds, t("policies.error.refreshTtlRange")],
    [draft.login.maxFailures, POLICY_RANGES.maxFailures, t("policies.error.maxFailuresRange")],
    [draft.login.lockMinutes, POLICY_RANGES.lockMinutes, t("policies.error.lockMinutesRange")],
    [draft.login.backoffFactor, POLICY_RANGES.backoffFactor, t("policies.error.backoffFactorRange")],
    [draft.login.mfaChallengeTtlSeconds, POLICY_RANGES.mfaChallengeTtlSeconds, t("policies.error.mfaTtlRange")],
    [draft.login.mfaChallengeMaxAttempts, POLICY_RANGES.mfaChallengeMaxAttempts, t("policies.error.mfaAttemptsRange")],
    [draft.login.maxSessions ?? DEFAULTS.maxSessions, POLICY_RANGES.maxSessions, "max_sessions must be 0-100"],
    [draft.login.idleTimeoutMinutes ?? DEFAULTS.idleTimeoutMinutes, POLICY_RANGES.idleTimeoutMinutes, "idle_timeout_minutes must be 0-10080"],
    [draft.login.absoluteTimeoutMinutes ?? DEFAULTS.absoluteTimeoutMinutes, POLICY_RANGES.absoluteTimeoutMinutes, "absolute_timeout_minutes must be 0-43200"],
  ];
  for (const [value, range, message] of checks) {
    const invalid = inRange(value, range, message);
    if (invalid) return invalid;
  }
  // 服务端 domain.TokenPolicy.Validate 的同一条关系约束：refresh 至少是
  // access 的两倍。前端只做提前反馈，拒绝权仍属于服务端。
  const accessTtl = draft.auth.token?.accessTtlSeconds ?? DEFAULTS.accessTtlSeconds;
  const refreshTtl = draft.auth.token?.refreshTtlSeconds ?? DEFAULTS.refreshTtlSeconds;
  if (refreshTtl < 2 * accessTtl) return t("policies.error.refreshBelowTwiceAccess");

  const features = parseFeatures(draft.advanced?.featuresJSON ?? "");
  if (features.error) return features.error;
  const claims = parseClaims(draft.advanced?.customClaimsJSON ?? "");
  if (claims.error) return claims.error;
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
