// 31 个管理端写 action 的唯一实现：每个 action 只声明领域意图（WriteSpec），
// 不感知模式仲裁、通知、失效与机器码——那些由 AdminWriteModule 统一执行。
// 10 个有 live 端点；21 个为后端缺口（live:null），其中 exportAudit 声明 refresh:"none"。

import type { Dispatch, SetStateAction } from "react";
import type {
  AppItem, Branding, ConsoleData, Permission, Policies, Provider, Role, RoleBinding, ScimToken, User, Webhook,
} from "./data.ts";
import type { AdminWriteModule } from "./write-ports.ts";

export interface AdminWriteActions {
  addOrg: (input: { name: string; code: string; parentId?: string }) => void;
  removeOrg: (id: string) => void;
  addUser: (input: { name: string; username: string; password: string; email: string; orgIds: string[] }) => void;
  toggleUserStatus: (id: string) => void;
  removeUser: (id: string) => void;
  resetPassword: (id: string) => void;
  forceLogout: (id: string) => void;
  assignUserOrgs: (id: string, orgIds: string[]) => void;
  addRole: (name: string, scope: string) => void;
  saveRolePermissions: (id: string, permissions: string[]) => void;
  addRoleBinding: (roleId: string, binding: Omit<RoleBinding, "id">) => void;
  removeRoleBinding: (roleId: string, bindingId: string) => void;
  setRoleDataScope: (roleId: string, scope: string) => void;
  addPermission: (input: Omit<Permission, "id" | "roleCount">) => void;
  removePermission: (id: string) => void;
  addProvider: (input: Pick<Provider, "key" | "name" | "type" | "callback">) => void;
  saveProvider: (key: string, patch: Partial<Provider>) => void;
  removeProvider: (key: string) => void;
  testProvider: (key: string) => void;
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

/** 只声明 action 真正用到的 live 原语，避免工厂依赖整个 api 模块。 */
export interface AdminActionApi {
  createOrg(input: { name: string; code: string; parentId?: string }): Promise<unknown>;
  deleteOrg(id: string): Promise<unknown>;
  createUser(input: { username: string; password: string; displayName: string; email?: string; orgIds?: string[] }): Promise<unknown>;
  setUserStatus(id: string, status: string): Promise<unknown>;
  deleteUser(id: string): Promise<unknown>;
  setUserOrgs(id: string, orgIds: string[]): Promise<unknown>;
  updateProvider(key: string, input: { name?: string; config?: Record<string, unknown>; status?: string }): Promise<unknown>;
  deleteProvider(key: string): Promise<unknown>;
  createScimToken(name: string): Promise<{ token: string }>;
  revokeScimToken(id: string): Promise<unknown>;
}

export interface AdminActionDeps {
  write: AdminWriteModule;
  data: ConsoleData;
  setData: Dispatch<SetStateAction<ConsoleData>>;
  api: AdminActionApi;
}

export function createAdminActions({ write, data, setData, api }: AdminActionDeps): AdminWriteActions {
  return {
    addOrg: (input) => {
      void write.execute({
        intent: "ORG_CREATE", label: "创建组织", refresh: "server",
        live: () => api.createOrg(input),
        applyLocal: () => {
          const id = `o${Date.now()}`;
          setData((current) => ({ ...current, orgs: [...current.orgs, {
            id, name: input.name, code: input.code, parentId: input.parentId || null,
            path: input.parentId ? `${current.orgs.find((org) => org.id === input.parentId)?.path || "/1"}/${id}` : `/1/${id}`,
            memberCount: 0, bindingCount: 0, status: "active" as const,
          }] }));
          return id;
        },
      });
    },
    removeOrg: (id) => {
      void write.execute({
        intent: "ORG_DELETE", label: "删除组织", refresh: "server",
        live: () => api.deleteOrg(id),
        applyLocal: () => {
          setData((current) => ({ ...current, orgs: current.orgs.filter((org) => org.id !== id && org.parentId !== id) }));
        },
      });
    },
    addUser: (input) => {
      void write.execute({
        intent: "USER_CREATE", label: "创建用户", refresh: "server",
        live: () => api.createUser({
          username: input.username, password: input.password, displayName: input.name,
          email: input.email, orgIds: input.orgIds,
        }),
        applyLocal: () => {
          const user: User = {
            id: `u_${Math.random().toString(16).slice(2, 6)}`,
            name: input.name, username: input.username, status: "active", orgIds: input.orgIds,
            phone: "—", email: input.email, lastLogin: "—", mfa: false, sessions: 0, roles: [],
          };
          setData((current) => ({ ...current, users: [user, ...current.users] }));
          return user;
        },
      });
    },
    toggleUserStatus: (id) => {
      const current = data.users.find((user) => user.id === id);
      const status = current?.status === "active" ? "disabled" : "active";
      void write.execute({
        intent: "USER_STATUS", label: status === "active" ? "启用账号" : "停用账号", refresh: "server",
        live: () => api.setUserStatus(id, status),
        applyLocal: () => {
          setData((state) => ({ ...state, users: state.users.map((user) => (user.id === id ? { ...user, status } : user)) }));
          return status;
        },
      });
    },
    removeUser: (id) => {
      void write.execute({
        intent: "USER_DELETE", label: "删除用户", refresh: "server",
        live: () => api.deleteUser(id),
        applyLocal: () => {
          setData((current) => ({ ...current, users: current.users.filter((user) => user.id !== id) }));
        },
      });
    },
    resetPassword: (id) => {
      void write.execute({
        intent: "USER_PASSWORD_RESET", label: "重置密码", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, audit: [{
            id: `rp-${Date.now()}`, at: "刚刚", event: "管理员重置密码", actor: id, ip: "console", result: "success" as const,
          }, ...current.audit] }));
        },
      });
    },
    forceLogout: (id) => {
      void write.execute({
        intent: "USER_FORCE_LOGOUT", label: "强制下线", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, users: current.users.map((user) => (user.id === id ? { ...user, sessions: 0 } : user)) }));
        },
      });
    },
    assignUserOrgs: (id, orgIds) => {
      void write.execute({
        intent: "USER_ORGS_UPDATE", label: "更新组织归属", refresh: "server",
        live: () => api.setUserOrgs(id, orgIds),
        applyLocal: () => {
          setData((current) => ({ ...current, users: current.users.map((user) => (user.id === id ? { ...user, orgIds } : user)) }));
          return orgIds;
        },
      });
    },
    addRole: (name, roleScope) => {
      void write.execute({
        intent: "ROLE_CREATE", label: "创建角色", live: null, refresh: "none",
        applyLocal: () => {
          const role: Role = { id: `r${Date.now()}`, name, scope: roleScope, members: 0, permissions: [], dataScope: "SELF", bindings: [] };
          setData((current) => ({ ...current, roles: [...current.roles, role] }));
          return role;
        },
      });
    },
    saveRolePermissions: (id, permissions) => {
      void write.execute({
        intent: "ROLE_PERMISSIONS_SAVE", label: "保存权限", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, roles: current.roles.map((role) => (role.id === id ? { ...role, permissions } : role)) }));
          return permissions;
        },
      });
    },
    addRoleBinding: (roleId, binding) => {
      void write.execute({
        intent: "ROLE_BINDING_ADD", label: "添加成员", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, roles: current.roles.map((role) => (role.id === roleId
            ? { ...role, members: role.members + 1, bindings: [...role.bindings, { ...binding, id: `b${Date.now()}` }] }
            : role)) }));
        },
      });
    },
    removeRoleBinding: (roleId, bindingId) => {
      void write.execute({
        intent: "ROLE_BINDING_REMOVE", label: "移除成员", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, roles: current.roles.map((role) => (role.id === roleId
            ? { ...role, members: role.members - 1, bindings: role.bindings.filter((binding) => binding.id !== bindingId) }
            : role)) }));
        },
      });
    },
    setRoleDataScope: (roleId, roleScope) => {
      void write.execute({
        intent: "ROLE_DATA_SCOPE", label: "更新数据范围", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, roles: current.roles.map((role) => (role.id === roleId ? { ...role, dataScope: roleScope } : role)) }));
          return roleScope;
        },
      });
    },
    addPermission: (input) => {
      void write.execute({
        intent: "PERMISSION_CREATE", label: "创建权限", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, permissions: [...current.permissions, { ...input, id: `p${Date.now()}`, roleCount: 0 }] }));
          return input;
        },
      });
    },
    removePermission: (id) => {
      void write.execute({
        intent: "PERMISSION_DELETE", label: "删除权限", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, permissions: current.permissions.filter((permission) => permission.id !== id) }));
        },
      });
    },
    addProvider: (input) => {
      void write.execute({
        intent: "IDP_CREATE", label: "添加身份来源", live: null, refresh: "none",
        applyLocal: () => {
          const provider: Provider = { ...input, status: "active", lastUsed: "—", clientId: "—", issuer: "—", claims: "—" };
          setData((current) => ({ ...current, providers: [...current.providers, provider] }));
          return provider;
        },
      });
    },
    saveProvider: (key, patch) => {
      void write.execute({
        intent: "IDP_SAVE", label: "保存配置", refresh: "server",
        live: () => api.updateProvider(key, {
          ...(patch.name ? { name: patch.name } : {}),
          ...(patch.status ? { status: patch.status } : {}),
        }),
        applyLocal: () => {
          setData((current) => ({ ...current, providers: current.providers.map((provider) => (provider.key === key ? { ...provider, ...patch } : provider)) }));
          return patch;
        },
      });
    },
    removeProvider: (key) => {
      void write.execute({
        intent: "IDP_DELETE", label: "删除身份来源", refresh: "server",
        live: () => api.deleteProvider(key),
        applyLocal: () => {
          setData((current) => ({ ...current, providers: current.providers.filter((provider) => provider.key !== key) }));
        },
      });
    },
    testProvider: (key) => {
      void write.execute({
        intent: "IDP_TEST", label: "测试连接", live: null, refresh: "none",
        gapMessage: `已向「${key}」发送测试请求（后端测试连接接口待补齐）`,
        applyLocal: () => undefined,
      });
    },
    addScimToken: (name) => {
      void write.execute<unknown>({
        intent: "SCIM_TOKEN_CREATE", label: "创建 Token", refresh: "server",
        live: () => api.createScimToken(name),
        applyLocal: () => {
          const token: ScimToken = { id: `s${Date.now()}`, name, prefix: `scim_${Math.random().toString(16).slice(2, 6)}…`, lastUsed: "从未使用" };
          setData((current) => ({ ...current, scimTokens: [token, ...current.scimTokens] }));
          return token;
        },
        onCredential: (value) => {
          // demo/gap 分支不会调用此提取器；只有 live 的服务端返回值才可能含明文。
          if (!value || typeof value !== "object" || !("token" in value)) return null;
          const plain = (value as { token?: unknown }).token;
          if (typeof plain !== "string" || plain.length === 0) return null;
          return { label: "SCIM Token", value: plain, hint: "仅创建时返回一次，请立即复制" };
        },
      });
    },
    removeScimToken: (id) => {
      void write.execute({
        intent: "SCIM_TOKEN_REVOKE", label: "吊销 Token", refresh: "server",
        live: () => api.revokeScimToken(id),
        applyLocal: () => {
          setData((current) => ({ ...current, scimTokens: current.scimTokens.filter((token) => token.id !== id) }));
        },
      });
    },
    addWebhook: (input) => {
      void write.execute({
        intent: "WEBHOOK_CREATE", label: "添加 Webhook", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, webhooks: [...current.webhooks, { ...input, id: `w${Date.now()}` }] }));
          return input;
        },
      });
    },
    toggleWebhook: (id) => {
      void write.execute({
        intent: "WEBHOOK_TOGGLE", label: "更新 Webhook", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, webhooks: current.webhooks.map((hook) => (hook.id === id
            ? { ...hook, status: hook.status === "active" ? "disabled" : "active" } : hook)) }));
        },
      });
    },
    removeWebhook: (id) => {
      void write.execute({
        intent: "WEBHOOK_DELETE", label: "删除 Webhook", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, webhooks: current.webhooks.filter((hook) => hook.id !== id) }));
        },
      });
    },
    addApp: (input) => {
      void write.execute({
        intent: "APP_CREATE", label: "注册应用", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, apps: [...current.apps, { ...input, id: `a${Date.now()}` }] }));
          return input;
        },
      });
    },
    toggleApp: (id) => {
      void write.execute({
        intent: "APP_TOGGLE", label: "更新应用", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, apps: current.apps.map((app) => (app.id === id
            ? { ...app, status: app.status === "active" ? "disabled" : "active" } : app)) }));
        },
      });
    },
    removeApp: (id) => {
      void write.execute({
        intent: "APP_DELETE", label: "删除应用", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, apps: current.apps.filter((app) => app.id !== id) }));
        },
      });
    },
    updateBranding: (patch) => {
      void write.execute({
        intent: "BRANDING_SAVE", label: "保存草稿", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, branding: { ...current.branding, ...patch, draftVersion: current.branding.draftVersion + 1 } }));
          return patch;
        },
      });
    },
    publishBranding: () => {
      void write.execute({
        intent: "BRANDING_PUBLISH", label: "发布品牌", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, branding: { ...current.branding, publishedAt: "刚刚" } }));
        },
      });
    },
    savePolicies: (patch) => {
      void write.execute({
        intent: "POLICY_SAVE", label: "保存策略", live: null, refresh: "none",
        applyLocal: () => {
          setData((current) => ({ ...current, policies: {
            ...current.policies, ...patch, version: current.policies.version + 1,
            password: { ...current.policies.password, ...(patch.password || {}) },
            login: { ...current.policies.login, ...(patch.login || {}) },
            ssoMfa: { ...current.policies.ssoMfa, ...(patch.ssoMfa || {}) },
          } }));
          return patch;
        },
      });
    },
    exportAudit: () => {
      void write.execute({
        intent: "AUDIT_EXPORT", label: "导出审计", live: null, refresh: "none",
        applyLocal: () => {
          const csv = ["时间,事件,操作者,来源 IP,结果", ...data.audit.map((event) =>
            [event.at, event.event, event.actor, event.ip, event.result === "success" ? "成功" : "失败"].join(","))].join("\n");
          const url = URL.createObjectURL(new Blob([`\ufeff${csv}`], { type: "text/csv;charset=utf-8" }));
          const link = document.createElement("a");
          link.href = url;
          link.download = "audit.csv";
          link.click();
          URL.revokeObjectURL(url);
        },
      });
    },
  };
}
