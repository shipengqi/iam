// 租户密码策略的深模块：一个实例拥有一个租户的一份原始配置，
// 调用方只需「加载 → 改 password 草稿 → 保存」，不必知道后端是三段 JSON、
// 更新是全量 PUT、也不能自行拼装 auth/login。校验与 wire 映射都在这里。

import type { PasswordPolicyDraft, TenantConfig } from "./tenant-config.ts";

export interface TenantPolicyPort {
  /** 读取当前租户配置；adapter 负责 Bearer / 租户头。 */
  load(): Promise<TenantConfig>;
  /** 全量回传配置；adapter 通过写模块执行，成功后返回服务端确认的配置。 */
  save(config: TenantConfig): Promise<TenantConfig>;
}

function passwordDraft(config: TenantConfig): PasswordPolicyDraft {
  const policy = config.password;
  return {
    minLength: policy.min_length,
    maxLength: policy.max_length,
    requireUpper: policy.require_upper,
    requireLower: policy.require_lower,
    requireDigit: policy.require_digit,
    requireSymbol: policy.require_symbol,
    checkLeaked: policy.check_leaked,
  };
}

function withPassword(config: TenantConfig, draft: PasswordPolicyDraft): TenantConfig {
  return {
    ...config,
    password: {
      ...config.password,
      min_length: draft.minLength,
      max_length: draft.maxLength,
      require_upper: draft.requireUpper,
      require_lower: draft.requireLower,
      require_digit: draft.requireDigit,
      require_symbol: draft.requireSymbol,
      check_leaked: draft.checkLeaked,
    },
  };
}

// 与后端 domain.Validate 的 password 区间一致；只用于即时反馈，
// 服务端校验仍是拒绝非法配置的唯一权威。
export function validatePasswordDraft(draft: PasswordPolicyDraft): string | null {
  if (!Number.isInteger(draft.minLength) || draft.minLength < 4 || draft.minLength > 64) {
    return "最小长度需为 4–64 的整数";
  }
  if (!Number.isInteger(draft.maxLength) || draft.maxLength > 256) {
    return "最大长度需为不超过 256 的整数";
  }
  if (draft.maxLength < draft.minLength) {
    return "最大长度不能小于最小长度";
  }
  return null;
}

export interface TenantPolicyEditor {
  /** 加载并投影出 password 草稿；重复调用以服务端最新配置为准。 */
  loadPassword(): Promise<PasswordPolicyDraft>;
  /** 仅提交 password 改动，auth/login 原样保留；返回服务端确认后的草稿。 */
  savePassword(draft: PasswordPolicyDraft): Promise<PasswordPolicyDraft>;
}

export function createTenantPolicyModule(port: TenantPolicyPort): TenantPolicyEditor {
  let loaded: TenantConfig | null = null;

  return {
    async loadPassword() {
      loaded = await port.load();
      return passwordDraft(loaded);
    },
    async savePassword(draft) {
      if (!loaded) throw new Error("策略尚未加载，请刷新后重试");
      const invalid = validatePasswordDraft(draft);
      if (invalid) throw new Error(invalid);
      const saved = await port.save(withPassword(loaded, draft));
      // 只有服务端确认后才替换基准，失败重试仍基于同一份原始 auth/login。
      loaded = saved;
      return passwordDraft(saved);
    },
  };
}
