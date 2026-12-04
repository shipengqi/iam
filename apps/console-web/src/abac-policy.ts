import { t } from "./i18n/index.ts";
// ABAC 策略编辑的深模块：条件 JSON 文本、基础字段与写请求负载在这里转换，
// 服务端 rbac.ValidateCondition 仍是条件语义的唯一权威。

import type { ABACPolicy, ABACPolicyInput } from "./data.ts";

export interface ABACDraft {
  name: string;
  effect: "allow" | "deny";
  resource: string;
  action: string;
  conditionsText: string;
  priority: string;
  enabled: boolean;
}

export function abacDraftOf(policy?: ABACPolicy): ABACDraft {
  if (!policy) {
    return {
      name: "", effect: "allow", resource: "", action: "",
      conditionsText: "{}", priority: "0", enabled: true,
    };
  }
  return {
    name: policy.name,
    effect: policy.effect,
    resource: policy.resource,
    action: policy.action,
    conditionsText: JSON.stringify(policy.conditions ?? {}, null, 2),
    priority: String(policy.priority),
    enabled: policy.enabled,
  };
}

export function validateABACDraft(draft: ABACDraft): string | null {
  if (!draft.name.trim()) return t("abac.error.nameRequired");
  if (!draft.resource.trim() || !draft.action.trim()) return t("abac.error.resourceActionRequired");
  if (draft.effect !== "allow" && draft.effect !== "deny") return t("abac.error.effectInvalid");
  const priority = Number(draft.priority);
  if (!Number.isInteger(priority)) return t("abac.error.priorityInvalid");
  try {
    const parsed = JSON.parse(draft.conditionsText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return t("abac.error.conditionsObject");
    }
  } catch {
    return t("abac.error.conditionsJSON");
  }
  return null;
}

export function abacInputOf(draft: ABACDraft): ABACPolicyInput {
  return {
    name: draft.name.trim(),
    effect: draft.effect,
    resource: draft.resource.trim(),
    action: draft.action.trim(),
    conditions: JSON.parse(draft.conditionsText) as Record<string, unknown>,
    priority: Number(draft.priority),
    enabled: draft.enabled,
  };
}
