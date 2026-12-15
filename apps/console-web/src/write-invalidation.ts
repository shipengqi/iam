// 写意图 → 受影响读取集合的唯一映射。
// 写成功或角色权限冲突后只失效这些集合，不再整表重读全部控制台数据；
// 草稿集合（policies/abac/orgMfa）由 draft-collection 自己重载，但仍在映射中
// 标明归属，便于诊断与未来统一失效通道。

import type { LoadedCollection } from "./origins.ts";
import type { WriteIntent } from "./write-ports.ts";

export const INVALIDATED_COLLECTIONS: Record<WriteIntent, readonly LoadedCollection[]> = {
  ORG_CREATE: ["orgs"],
  ORG_MFA_SAVE: ["orgMfa"],
  ORG_DELETE: ["orgs", "users", "roles"],

  USER_CREATE: ["users"],
  USER_UPDATE: ["users"],
  USER_PHONE_UPDATE: ["users"],
  USER_EMAIL_UPDATE: ["users"],
  USER_STATUS: ["users"],
  USER_DELETE: ["users", "roles"],
  USER_PASSWORD_RESET: ["users"],
  USER_FORCE_LOGOUT: ["users"],
  USER_UNLOCK: ["users"],
  USER_EMAIL_RESEND: ["users"],
  USER_EMAIL_VERIFY: ["users"],
  USER_ORGS_UPDATE: ["users", "orgs"],

  ROLE_CREATE: ["roles"],
  ROLE_UPDATE: ["roles"],
  ROLE_PERMISSIONS_SET: ["roles"],
  ROLE_BINDING_ADD: ["roles", "users"],
  ROLE_BINDING_REMOVE: ["roles", "users"],
  ROLE_EXCLUSION_CREATE: ["roles"],
  ROLE_EXCLUSION_DELETE: ["roles"],
  GROUP_BINDING_ADD: ["roles", "users"],
  GROUP_BINDING_REMOVE: ["roles", "users"],
  ROLE_DATA_SCOPE: [],

  PERMISSION_CREATE: ["permissions", "roles"],
  PERMISSION_DELETE: ["permissions", "roles"],

  IDP_CREATE: ["providers"],
  IDP_SAVE: ["providers"],
  IDP_DELETE: ["providers"],
  IDP_TEST: [],
  IDENTITY_MAPPING_PREBIND: ["users"],

  SCIM_TOKEN_CREATE: ["scimTokens"],
  SCIM_TOKEN_REVOKE: ["scimTokens"],

  APP_CREATE: ["apps"],
  APP_TOGGLE: ["apps"],
  APP_DELETE: ["apps"],
  APP_BRANDING_SAVE: ["apps"],
  APP_BRANDING_PUBLISH: ["apps"],

  POLICY_SAVE: ["policies"],

  ABAC_CREATE: ["abac"],
  ABAC_SAVE: ["abac"],
  ABAC_DELETE: ["abac"],

  BRANDING_SAVE: ["branding"],
  BRANDING_PUBLISH: ["branding"],

  WEBHOOK_CREATE: ["webhooks"],
  WEBHOOK_TOGGLE: ["webhooks"],
  WEBHOOK_DELETE: ["webhooks"],
  WEBHOOK_TEST: ["webhooks"],
};

export function invalidatedCollections(intent: WriteIntent): readonly LoadedCollection[] {
  return INVALIDATED_COLLECTIONS[intent];
}
