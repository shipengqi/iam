// 控制台写意图的唯一声明式注册表。
//
// 每个写意图只在这里声明一次：受影响集合（invalidates）、HTTP wire 序列化（request）、
// 可选动态文案（label）、未实现提示（gapMessage）与一次性密钥提取（onCredential）。
// HTTP 方法与路径模板完全来自生成的 admin-contract.generated.ts（ROUTES / INTENTS），
// 杜绝手写 method 或平行表漂移。

import { t } from "./i18n/index.ts";
import type { PathVars } from "./admin-contract.generated.ts";
import { toBackendScope } from "./scope.ts";
import { accountStatusToWire, clientStatusToWire, webhookStatusToWire } from "./status.ts";
import type { LoadedCollection } from "./origins.ts";
import type {
  HttpTransport,
  LiveIntent,
  LocalOnlyIntent,
  OneTimeCredential,
  WriteIntent,
  WriteParams,
} from "./write-ports.ts";

export type { HttpTransport };

export interface WireRequest {
  vars?: PathVars;
  body?: unknown;
}

export interface LiveIntentEntry<K extends WriteIntent> {
  target: ((params: WriteParams[K]) => string | null) | null;
  invalidates: readonly LoadedCollection[];
  request: (params: WriteParams[K]) => WireRequest;
  prepare?: (params: WriteParams[K]) => WriteParams[K];
  label?: (params: WriteParams[K]) => string;
  onCredential?: (value: unknown, params: WriteParams[K]) => OneTimeCredential | null;
}

interface LocalOnlyIntentEntry<K extends LocalOnlyIntent> {
  target: ((params: WriteParams[K]) => string | null) | null;
  invalidates: readonly LoadedCollection[];
  label?: (params: WriteParams[K]) => string;
  gapMessage?: () => string;
}

type WriteRegistry = {
  [K in WriteIntent]: K extends LiveIntent
    ? LiveIntentEntry<K>
    : K extends LocalOnlyIntent
      ? LocalOnlyIntentEntry<K>
      : never;
};

/**
 * 生成一次性重置密码：服务器密码策略要求大小写字母 + 数字 + 符号（至少 8 位）。
 * 用 Web Crypto 取值，保证每个类别至少出现一次后再洗牌，避免随机失败。
 */
export function generateResetPassword(): string {
  const classes = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%^&*"];
  const alphabet = classes.join("");
  // Rejection sampling avoids modulo bias; every draw uses fresh entropy.
  const randomIndex = (size: number): number => {
    const byte = new Uint8Array(1);
    const ceiling = 256 - 256 % size;
    do { globalThis.crypto.getRandomValues(byte); } while (byte[0] >= ceiling);
    return byte[0] % size;
  };
  const chars = classes.map((group) => group[randomIndex(group.length)]);
  while (chars.length < 16) chars.push(alphabet[randomIndex(alphabet.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join("");
}

function extractClientSecret(value: unknown): OneTimeCredential | null {
  if (!value || typeof value !== "object" || !("client_secret" in value)) return null;
  const plain = (value as { client_secret?: unknown }).client_secret;
  if (typeof plain !== "string" || !plain) return null;
  return { label: t("apps.clientSecret"), value: plain, hint: t("apps.secretHint") };
}

/** 所有控制台写意图的唯一声明表；类型层对生成的 INTENTS 穷举。 */
export const WRITE_REGISTRY: WriteRegistry = {
  // ── 组织与成员关系 ────────────────────────────────────────────────────────
  ORG_CREATE: {
    target: (p) => p.name,
    invalidates: ["orgs"],
    request: (input) => ({
      body: {
        name: input.name,
        code: input.code,
        ...(input.parentId ? { parent_id: input.parentId } : {}),
      },
    }),
  },
  ORG_MOVE: {
    target: (p) => p.id,
    invalidates: ["orgs"],
    request: ({ id, parentId }) => ({
      vars: { id },
      body: { parent_id: parentId ?? "" },
    }),
  },
  ORG_MFA_SAVE: {
    target: (p) => p.id,
    invalidates: ["orgMfa"],
    request: ({ id, policy }) => ({ vars: { id }, body: policy }),
  },
  ORG_DELETE: {
    target: (p) => p.id,
    invalidates: ["orgs", "users", "roles"],
    request: ({ id }) => ({ vars: { id } }),
  },
  ORG_MEMBERSHIP_STATUS: {
    target: (p) => p.membershipId,
    invalidates: ["users", "orgs"],
    label: ({ status }) => (status === "suspended" ? "暂停组织成员关系" : "恢复组织成员关系"),
    request: ({ orgId, membershipId, status }) => ({
      vars: { id: orgId, membership_id: membershipId },
      body: { status },
    }),
  },

  // ── 租户共享用户账号 ──────────────────────────────────────────────────────
  USER_CREATE: {
    target: (p) => p.name,
    invalidates: ["users"],
    request: (input) => ({
      body: {
        username: input.username,
        password: input.password,
        display_name: input.name,
        ...(input.email ? { email: input.email } : {}),
        ...(input.orgIds?.length ? { org_ids: input.orgIds } : {}),
      },
    }),
  },
  USER_UPDATE: {
    target: (p) => p.id,
    invalidates: ["users"],
    request: ({ id, patch }) => ({
      vars: { id },
      body: {
        ...(patch.displayName !== undefined ? { display_name: patch.displayName } : {}),
        ...(patch.avatarUrl !== undefined ? { avatar_url: patch.avatarUrl } : {}),
      },
    }),
  },
  USER_PHONE_UPDATE: {
    target: (p) => p.id,
    invalidates: ["users"],
    request: ({ id, phone }) => ({ vars: { id }, body: { phone } }),
  },
  USER_EMAIL_UPDATE: {
    target: (p) => p.id,
    invalidates: ["users"],
    request: ({ id, email }) => ({ vars: { id }, body: { email } }),
  },
  USER_STATUS: {
    target: (p) => p.id,
    invalidates: ["users"],
    label: ({ status }) => (status === "active" ? t("users.enableAccount") : t("users.disableAccount")),
    request: ({ id, status }) => ({ vars: { id }, body: { status: accountStatusToWire(status) } }),
  },
  USER_DELETE: {
    target: (p) => p.id,
    invalidates: ["users", "roles"],
    request: ({ id }) => ({ vars: { id } }),
  },
  USER_PASSWORD_RESET: {
    target: (p) => p.id,
    invalidates: ["users"],
    prepare: (params) => ({ ...params, newPassword: params.newPassword || generateResetPassword() }),
    request: ({ id, newPassword }) => ({ vars: { id }, body: { new_password: newPassword } }),
    onCredential: (_value, params) => (params.newPassword
      ? { label: t("users.resetPasswordLabel"), value: params.newPassword, hint: t("users.passwordHint") }
      : null),
  },
  USER_FORCE_LOGOUT: {
    target: (p) => p.id,
    invalidates: ["users"],
    request: ({ id }) => ({ vars: { id } }),
  },
  USER_UNLOCK: {
    target: (p) => p.id,
    invalidates: ["users"],
    label: () => t("users.unlock"),
    request: ({ id }) => ({ vars: { id } }),
  },
  USER_EMAIL_RESEND: {
    target: (p) => p.id,
    invalidates: ["users"],
    label: () => t("users.resendVerification"),
    request: ({ id }) => ({ vars: { id } }),
  },
  USER_EMAIL_VERIFY: {
    target: (p) => p.id,
    invalidates: ["users"],
    label: () => t("users.markVerified"),
    request: ({ id, email }) => ({ vars: { id }, body: { email } }),
  },
  USER_ORGS_UPDATE: {
    target: (p) => p.id,
    invalidates: ["users", "orgs"],
    request: ({ id, orgIds }) => ({ vars: { id }, body: { org_ids: orgIds } }),
  },

  // ── 角色、权限、互斥、组授权与委派 ────────────────────────────────────────
  ROLE_CREATE: {
    target: (p) => p.name,
    invalidates: ["roles"],
    request: (input) => ({
      body: {
        // 后端 RoleInput 必填 code；console 表单只收集名称与范围，据此生成稳定 code。
        code: input.name.trim().toLowerCase().replace(/\s+/g, "-"),
        name: input.name,
        scope_type: toBackendScope(input.scope),
      },
    }),
  },
  ROLE_UPDATE: {
    target: (p) => p.id,
    invalidates: ["roles"],
    request: (input) => ({
      vars: { id: input.id },
      body: {
        code: input.code,
        name: input.name,
        description: input.description,
        parent_id: input.parentId,
        scope_type: toBackendScope(input.scope),
      },
    }),
  },
  ROLE_DELETE: {
    target: (p) => p.id,
    invalidates: ["roles", "users"],
    request: ({ id }) => ({ vars: { id } }),
  },
  ROLE_PERMISSIONS_SET: {
    target: (p) => p.id,
    invalidates: ["roles"],
    request: (input) => ({
      vars: { id: input.id },
      body: { current_permission_ids: input.current, permission_ids: input.permissions },
    }),
  },
  ROLE_BINDING_ADD: {
    target: (p) => p.roleId,
    invalidates: ["roles", "users"],
    request: (input) => ({
      body: {
        role_id: input.roleId,
        user_id: input.binding.userId,
        ...(input.binding.org?.id ? { org_id: input.binding.org.id } : {}),
        inherit: input.binding.inherit,
      },
    }),
  },
  ROLE_BINDING_REMOVE: {
    target: (p) => p.bindingId,
    invalidates: ["roles", "users"],
    request: ({ bindingId }) => ({ vars: { id: bindingId } }),
  },
  ROLE_EXCLUSION_CREATE: {
    target: null,
    invalidates: ["roles"],
    request: ({ roleAId, roleBId }) => ({ body: { role_a_id: roleAId, role_b_id: roleBId } }),
  },
  ROLE_EXCLUSION_DELETE: {
    target: (p) => p.id,
    invalidates: ["roles"],
    request: ({ id }) => ({ vars: { id } }),
  },
  ROLE_DELEGATION_PUBLISH: {
    target: (p) => p.delegateBindingId,
    invalidates: ["roles"],
    request: (input) => ({
      body: {
        delegate_binding_id: input.delegateBindingId,
        role_id: input.roleId,
        ...(input.orgId ? { org_id: input.orgId } : {}),
        inherit: Boolean(input.inherit),
      },
    }),
  },
  ROLE_DELEGATION_REVOKE: {
    target: (p) => p.id,
    invalidates: ["roles"],
    request: ({ id }) => ({ vars: { id } }),
  },
  GROUP_BINDING_ADD: {
    target: (p) => p.roleId,
    invalidates: ["roles", "users"],
    request: ({ groupId, roleId }) => ({ body: { group_id: groupId, role_id: roleId } }),
  },
  GROUP_BINDING_REMOVE: {
    target: (p) => p.id,
    invalidates: ["roles", "users"],
    request: ({ id }) => ({ vars: { id } }),
  },
  ROLE_DATA_SCOPE: {
    target: (p) => p.roleId,
    invalidates: [],
  },
  PERMISSION_CREATE: {
    target: null,
    invalidates: ["permissions", "roles"],
    request: ({ input }) => ({
      body: {
        code: input.code,
        resource: input.resource,
        action: input.action,
        ...(input.effect ? { effect: input.effect } : {}),
        description: input.description,
      },
    }),
  },
  PERMISSION_DELETE: {
    target: (p) => p.id,
    invalidates: ["permissions", "roles"],
    request: ({ id }) => ({ vars: { id } }),
  },

  // ── 外部身份源与身份映射 ──────────────────────────────────────────────────
  IDP_CREATE: {
    target: (p) => p.key,
    invalidates: ["providers"],
    request: (input) => ({
      body: {
        key: input.key,
        name: input.name,
        type: input.type,
        config: input.config && Object.keys(input.config).length > 0
          ? input.config
          : { callback_url: input.callback },
      },
    }),
  },
  IDP_SAVE: {
    target: (p) => p.key,
    invalidates: ["providers"],
    request: ({ key, patch }) => ({
      vars: { key },
      body: {
        ...(patch.name ? { name: patch.name } : {}),
        ...(patch.status ? { status: patch.status } : {}),
        ...(patch.config ? { config: patch.config } : {}),
      },
    }),
  },
  IDP_DELETE: {
    target: (p) => p.key,
    invalidates: ["providers"],
    request: ({ key }) => ({ vars: { key } }),
  },
  IDP_TEST: {
    target: (p) => p.key,
    invalidates: [],
    gapMessage: () => t("write.connectionTestUnavailable"),
  },
  IDENTITY_MAPPING_PREBIND: {
    target: (p) => p.userId,
    invalidates: ["users"],
    request: (input) => ({
      body: {
        user_id: input.userId,
        provider_key: input.providerKey,
        subject: input.subject,
        ...(input.email ? { email: input.email } : {}),
        ...(input.emailVerified === undefined ? {} : { email_verified: input.emailVerified }),
      },
    }),
  },

  // ── SCIM 与 Webhook 集成 ─────────────────────────────────────────────────
  SCIM_TOKEN_CREATE: {
    target: (p) => p.name,
    invalidates: ["scimTokens"],
    request: ({ name }) => ({ body: { name } }),
    onCredential: (value) => {
      if (!value || typeof value !== "object" || !("token" in value)) return null;
      const plain = (value as { token?: unknown }).token;
      if (typeof plain !== "string" || plain.length === 0) return null;
      return { label: "SCIM Token", value: plain, hint: t("integrations.onlyOnceCopy") };
    },
  },
  SCIM_TOKEN_REVOKE: {
    target: (p) => p.id,
    invalidates: ["scimTokens"],
    request: ({ id }) => ({ vars: { id } }),
  },
  WEBHOOK_CREATE: {
    target: null,
    invalidates: ["webhooks"],
    request: (input) => ({
      body: {
        url: input.url,
        events: input.events,
        secret: input.secret ?? "",
        ...(input.status ? { status: webhookStatusToWire(input.status) } : {}),
      },
    }),
  },
  WEBHOOK_UPDATE: {
    target: (p) => p.id,
    invalidates: ["webhooks"],
    request: ({ id, status, url, events, secret }) => ({
      vars: { id },
      body: {
        ...(url !== undefined ? { url } : {}),
        ...(events !== undefined ? { events } : {}),
        ...(secret !== undefined && secret !== "" ? { secret } : {}),
        ...(status ? { status: webhookStatusToWire(status) } : {}),
      },
    }),
  },
  WEBHOOK_DELETE: {
    target: (p) => p.id,
    invalidates: ["webhooks"],
    request: ({ id }) => ({ vars: { id } }),
  },
  WEBHOOK_TEST: {
    target: (p) => p.id,
    invalidates: ["webhooks"],
    request: ({ id }) => ({ vars: { id } }),
  },

  // ── 应用与品牌 ────────────────────────────────────────────────────────────
  APP_CREATE: {
    target: (p) => p.name,
    invalidates: ["apps"],
    request: (input) => {
      const clientType = input.clientType ?? "public";
      // 后端要求 client_type 与 token_endpoint_auth_method 严格配对：
      // confidential 只接受 client_secret_basic，public 只接受 none。
      const authMethod = input.tokenEndpointAuthMethod ?? (clientType === "confidential" ? "client_secret_basic" : "none");
      return {
        body: {
          name: input.name,
          client_id: input.clientId,
          client_type: clientType,
          token_endpoint_auth_method: authMethod,
          redirect_uris: input.redirectURIs?.length ? input.redirectURIs : [input.callback],
          ...(input.status ? { status: clientStatusToWire(input.status) } : {}),
        },
      };
    },
    onCredential: (value) => extractClientSecret(value),
  },
  APP_UPDATE: {
    target: (p) => p.id,
    invalidates: ["apps"],
    request: (input) => ({
      vars: { id: input.id },
      body: {
        ...(input.status ? { status: clientStatusToWire(input.status) } : {}),
        ...(input.patch ?? {}),
      },
    }),
  },
  APP_DELETE: {
    target: (p) => p.id,
    invalidates: ["apps"],
    request: ({ id }) => ({ vars: { id } }),
  },
  APP_SECRET_ROTATE: {
    target: (p) => p.id,
    invalidates: ["apps"],
    request: ({ id }) => ({ vars: { id } }),
    onCredential: (value) => extractClientSecret(value),
  },
  APP_BRANDING_SAVE: {
    target: (p) => p.id,
    invalidates: ["apps"],
    request: ({ id, overlay }) => ({ vars: { id }, body: overlay }),
  },
  APP_BRANDING_PUBLISH: {
    target: (p) => p.id,
    invalidates: ["apps"],
    request: ({ id }) => ({ vars: { id } }),
  },
  BRANDING_SAVE: {
    target: null,
    invalidates: ["branding"],
    request: ({ config }) => {
      // 管理端元数据不进入 wire：后端只接受 packages/ui 的品牌字段。
      const { draftVersion: _draftVersion, publishedAt: _publishedAt, ...wire } = config;
      return { body: wire };
    },
  },
  BRANDING_PUBLISH: {
    target: null,
    invalidates: ["branding"],
    request: () => ({}),
  },

  // ── 租户安全策略与 ABAC ───────────────────────────────────────────────────
  POLICY_SAVE: {
    target: null,
    invalidates: ["policies"],
    request: ({ config }) => ({ body: config }),
  },
  ABAC_CREATE: {
    target: null,
    invalidates: ["abac"],
    request: ({ input }) => ({ body: input }),
  },
  ABAC_SAVE: {
    target: (p) => p.id,
    invalidates: ["abac"],
    request: ({ id, input }) => ({ vars: { id }, body: input }),
  },
  ABAC_DELETE: {
    target: (p) => p.id,
    invalidates: ["abac"],
    request: ({ id }) => ({ vars: { id } }),
  },
};
