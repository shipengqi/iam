// 31 个管理端写 action 的声明层：每个 action 只产出一份纯数据 spec
// （intent / 参数 / refresh / localOnly），不内联任何 live / local 分支。
// 执行由 AdminWriteModule 选择 HttpWritePort 或 LocalWritePort 完成。

import type {
  AppItem, Branding, ConsoleData, Permission, Policies, Provider, RoleBinding, Status, Webhook,
} from "./data.ts";
import type {
  AdminWriteModule, OneTimeCredential, WriteIntent, WriteParams, WriteSpec,
} from "./write-ports.ts";
import type { RoleScope } from "./scope.ts";

export interface AdminWriteActions {
  addOrg: (input: { name: string; code: string; parentId?: string }) => void;
  removeOrg: (id: string) => void;
  addUser: (input: { name: string; username: string; password: string; email: string; orgIds: string[] }) => void;
  toggleUserStatus: (id: string) => void;
  removeUser: (id: string) => void;
  resetPassword: (id: string) => void;
  forceLogout: (id: string) => void;
  assignUserOrgs: (id: string, orgIds: string[]) => void;
  addRole: (name: string, scope: RoleScope) => void;
  saveRolePermissions: (id: string, permissions: string[]) => void;
  addRoleBinding: (roleId: string, binding: Omit<RoleBinding, "id" | "createdAt"> & { orgId?: string }) => void;
  removeRoleBinding: (roleId: string, bindingId: string) => void;
  setRoleDataScope: (roleId: string, scope: string) => void;
  addPermission: (input: Omit<Permission, "id" | "roleCount">) => void;
  removePermission: (id: string) => void;
  addProvider: (input: Pick<Provider, "key" | "name" | "type" | "callback">) => void;
  saveProvider: (key: string, patch: Partial<Provider>) => void;
  removeProvider: (key: string) => void;
  testProvider: (key: string) => void;
  prebindIdentity: (input: { userId: string; providerKey: string; subject: string; email?: string; emailVerified?: boolean }) => void;
  addScimToken: (name: string) => void;
  removeScimToken: (id: string) => void;
  addWebhook: (input: Omit<Webhook, "id">) => void;
  toggleWebhook: (id: string) => void;
  removeWebhook: (id: string) => void;
  addApp: (input: Omit<AppItem, "id">) => void;
  toggleApp: (id: string) => void;
  removeApp: (id: string) => void;
  updateBranding: (patch: Partial<Branding>) => void;
  publishBranding: () => void;
  savePolicies: (patch: Partial<Policies>) => void;
  exportAudit: () => void;
}

interface ActionMeta {
  label: string;
  /** true = 后端没有该端点；执行永远交给 LocalWritePort。 */
  localOnly: boolean;
  /** 仅 live 成功后的失效声明。 */
  refresh: "server" | "none";
}

/** 每个写意图的元数据。是「是否 local-only / 成功后刷新什么」的唯一声明处。 */
export const ACTION_META: Record<WriteIntent, ActionMeta> = {
  ORG_CREATE: { label: "创建组织", localOnly: false, refresh: "server" },
  ORG_DELETE: { label: "删除组织", localOnly: false, refresh: "server" },
  USER_CREATE: { label: "创建用户", localOnly: false, refresh: "server" },
  USER_STATUS: { label: "更新账号状态", localOnly: false, refresh: "server" },
  USER_DELETE: { label: "删除用户", localOnly: false, refresh: "server" },
  USER_PASSWORD_RESET: { label: "重置密码", localOnly: false, refresh: "server" },
  USER_FORCE_LOGOUT: { label: "强制下线", localOnly: false, refresh: "server" },
  USER_ORGS_UPDATE: { label: "更新组织归属", localOnly: false, refresh: "server" },
  ROLE_CREATE: { label: "创建角色", localOnly: false, refresh: "server" },
  ROLE_PERMISSIONS_SAVE: { label: "保存权限", localOnly: false, refresh: "server" },
  ROLE_BINDING_ADD: { label: "添加成员", localOnly: false, refresh: "server" },
  ROLE_BINDING_REMOVE: { label: "移除成员", localOnly: false, refresh: "server" },
  ROLE_DATA_SCOPE: { label: "更新数据范围", localOnly: true, refresh: "none" },
  PERMISSION_CREATE: { label: "创建权限", localOnly: false, refresh: "server" },
  PERMISSION_DELETE: { label: "删除权限", localOnly: false, refresh: "server" },
  IDP_CREATE: { label: "添加身份来源", localOnly: false, refresh: "server" },
  IDP_SAVE: { label: "保存配置", localOnly: false, refresh: "server" },
  IDP_DELETE: { label: "删除身份来源", localOnly: false, refresh: "server" },
  IDP_TEST: { label: "测试连接", localOnly: true, refresh: "none" },
  IDENTITY_MAPPING_PREBIND: { label: "预置外部身份", localOnly: false, refresh: "server" },
  SCIM_TOKEN_CREATE: { label: "创建 Token", localOnly: false, refresh: "server" },
  SCIM_TOKEN_REVOKE: { label: "吊销 Token", localOnly: false, refresh: "server" },
  WEBHOOK_CREATE: { label: "添加 Webhook", localOnly: true, refresh: "none" },
  WEBHOOK_TOGGLE: { label: "更新 Webhook", localOnly: true, refresh: "none" },
  WEBHOOK_DELETE: { label: "删除 Webhook", localOnly: true, refresh: "none" },
  APP_CREATE: { label: "注册应用", localOnly: false, refresh: "server" },
  APP_TOGGLE: { label: "更新应用", localOnly: false, refresh: "server" },
  APP_DELETE: { label: "删除应用", localOnly: false, refresh: "server" },
  BRANDING_SAVE: { label: "保存草稿", localOnly: true, refresh: "none" },
  BRANDING_PUBLISH: { label: "发布品牌", localOnly: true, refresh: "none" },
  POLICY_SAVE: { label: "保存策略", localOnly: true, refresh: "none" },
  AUDIT_EXPORT: { label: "导出审计", localOnly: true, refresh: "none" },
};

/**
 * 生成一次性重置密码：服务器密码策略要求大小写字母 + 数字 + 符号（至少 8 位）。
 * 用 Web Crypto 取值，保证每个类别至少出现一次后再洗牌，避免随机失败。
 */
function generateResetPassword(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*";
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  const chars = ["A", "a", "7", "!"];
  for (let i = chars.length; i < bytes.length; i++) {
    chars.push(alphabet[bytes[i] % alphabet.length]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = bytes[i] % (i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join("");
}

export interface AdminActionDeps {
  write: AdminWriteModule;
  /** 只读快照：仅用于把当前状态（如账号/应用状态）折算成交付给 spec 的参数。 */
  data: ConsoleData;
}

interface SpecOverrides {
  label?: string;
  gapMessage?: string;
  onCredential?: (value: unknown) => OneTimeCredential | null;
}

export function createAdminActions({ write, data }: AdminActionDeps): AdminWriteActions {
  function run<K extends WriteIntent>(intent: K, params: WriteParams[K], overrides: SpecOverrides = {}): void {
    const meta = ACTION_META[intent];
    const spec = {
      intent,
      label: overrides.label ?? meta.label,
      params,
      refresh: meta.refresh,
      localOnly: meta.localOnly,
      ...(overrides.gapMessage ? { gapMessage: overrides.gapMessage } : {}),
      ...(overrides.onCredential ? { onCredential: overrides.onCredential } : {}),
    } as WriteSpec;
    void write.execute(spec);
  }

  return {
    addOrg: (input) => run("ORG_CREATE", input),
    removeOrg: (id) => run("ORG_DELETE", { id }),
    addUser: (input) => run("USER_CREATE", input),
    toggleUserStatus: (id) => {
      const current = data.users.find((user) => user.id === id);
      const status: Status = current?.status === "active" ? "disabled" : "active";
      run("USER_STATUS", { id, status }, { label: status === "active" ? "启用账号" : "停用账号" });
    },
    removeUser: (id) => run("USER_DELETE", { id }),
    resetPassword: (id) => {
      const newPassword = generateResetPassword();
      run("USER_PASSWORD_RESET", { id, newPassword }, {
        // 只在 live 成功时由 write module 展示；demo/local-gap 绝不吐出明文。
        onCredential: () => ({
          label: "重置后的密码",
          value: newPassword,
          hint: "仅本次展示，请立即交给用户",
        }),
      });
    },
    forceLogout: (id) => run("USER_FORCE_LOGOUT", { id }),
    assignUserOrgs: (id, orgIds) => run("USER_ORGS_UPDATE", { id, orgIds }),
    addRole: (name, scope) => run("ROLE_CREATE", { name, scope }),
    saveRolePermissions: (id, permissions) => run("ROLE_PERMISSIONS_SAVE", { id, permissions }),
    addRoleBinding: (roleId, binding) => run("ROLE_BINDING_ADD", { roleId, binding }),
    removeRoleBinding: (roleId, bindingId) => run("ROLE_BINDING_REMOVE", { roleId, bindingId }),
    setRoleDataScope: (roleId, scope) => run("ROLE_DATA_SCOPE", { roleId, scope }),
    addPermission: (input) => run("PERMISSION_CREATE", { input }),
    removePermission: (id) => run("PERMISSION_DELETE", { id }),
    addProvider: (input) => run("IDP_CREATE", input),
    saveProvider: (key, patch) => run("IDP_SAVE", { key, patch }),
    removeProvider: (key) => run("IDP_DELETE", { key }),
    testProvider: (key) => run("IDP_TEST", { key }, {
      // 本地适配器不会发起任何网络连接，文案不能声称已发送。
      gapMessage: "演示模式：未发起真实连接测试",
    }),
    prebindIdentity: (input) => run("IDENTITY_MAPPING_PREBIND", input),
    addScimToken: (name) => run("SCIM_TOKEN_CREATE", { name }, {
      // demo/local-gap 不会调用此提取器；只有 live 返回值才可能含明文。
      onCredential: (value) => {
        if (!value || typeof value !== "object" || !("token" in value)) return null;
        const plain = (value as { token?: unknown }).token;
        if (typeof plain !== "string" || plain.length === 0) return null;
        return { label: "SCIM Token", value: plain, hint: "仅创建时返回一次，请立即复制" };
      },
    }),
    removeScimToken: (id) => run("SCIM_TOKEN_REVOKE", { id }),
    addWebhook: (input) => run("WEBHOOK_CREATE", input),
    toggleWebhook: (id) => {
      const hook = data.webhooks.find((item) => item.id === id);
      const status: Status = hook?.status === "active" ? "disabled" : "active";
      run("WEBHOOK_TOGGLE", { id, status });
    },
    removeWebhook: (id) => run("WEBHOOK_DELETE", { id }),
    addApp: (input) => run("APP_CREATE", input, {
      // confidential 客户端 secret 只在创建响应里出现一次；demo/local-gap 不展示。
      onCredential: (value) => {
        if (!value || typeof value !== "object" || !("client_secret" in value)) return null;
        const plain = (value as { client_secret?: unknown }).client_secret;
        if (typeof plain !== "string" || !plain) return null;
        return { label: "应用 Client Secret", value: plain, hint: "仅本次展示，请立即交给应用开发者" };
      },
    }),
    toggleApp: (id) => {
      const app = data.apps.find((item) => item.id === id);
      const status: Status = app?.status === "active" ? "disabled" : "active";
      run("APP_TOGGLE", { id, status });
    },
    removeApp: (id) => run("APP_DELETE", { id }),
    updateBranding: (patch) => run("BRANDING_SAVE", { patch }),
    publishBranding: () => run("BRANDING_PUBLISH", {}),
    savePolicies: (patch) => run("POLICY_SAVE", { patch }),
    exportAudit: () => run("AUDIT_EXPORT", {}),
  };
}
