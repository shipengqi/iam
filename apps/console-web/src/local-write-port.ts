// 本地写 adapter：demo 模式与 local-gap 模式的唯一执行者。
//
// 这里只做「诚实的本地视图变更」：
//   - id 用可预测的稳定占位（local-<kind>-<n>），不伪装成服务端 ID；
//   - 不实现服务端领域规则（组织级联删除、物化 path、成员数自增等）；
//   - 不伪造 lastLogin / sessions / MFA 等服务端计算字段，页面回落到 `—`。
// 服务端才是领域规则的唯一持有者；本地 adapter 只是演示态的替身。

import type { ConsoleData, Org, Provider, Role, ScimToken, User } from "./data.ts";
import type { LocalWritePort, WriteSpec } from "./write-ports.ts";

export interface LocalWritePortDeps {
  current(): ConsoleData;
  update(updater: (current: ConsoleData) => ConsoleData): void;
}

export function createLocalWritePort({ current, update }: LocalWritePortDeps): LocalWritePort {
  let sequence = 0;
  const id = (kind: string) => `local-${kind}-${++sequence}`;

  return {
    transport: "local",
    perform(spec: WriteSpec): unknown {
      switch (spec.intent) {
        case "ORG_CREATE": {
          const org: Org = {
            id: id("org"),
            name: spec.params.name,
            code: spec.params.code,
            parentId: spec.params.parentId ?? null,
            path: "", // 物化路径由服务端计算，本地不伪造
            memberCount: 0,
            bindingCount: 0,
            status: "active",
          };
          update((data) => ({ ...data, orgs: [...data.orgs, org] }));
          return org;
        }
        case "ORG_DELETE": {
          // 服务端会级联处理子节点；本地不做级联，避免两套语义分叉。
          update((data) => ({ ...data, orgs: data.orgs.filter((org) => org.id !== spec.params.id) }));
          return undefined;
        }
        case "USER_CREATE": {
          const user: User = {
            id: id("user"),
            name: spec.params.name,
            username: spec.params.username,
            status: "active",
            orgIds: spec.params.orgIds,
            phone: "", // 未知，页面显示 —
            email: spec.params.email,
            lastLogin: null,
            mfa: null,
            sessions: null,
            roles: [], // 服务端负责角色绑定，新建时本地没有
          };
          update((data) => ({ ...data, users: [user, ...data.users] }));
          return user;
        }
        case "USER_STATUS": {
          update((data) => ({
            ...data,
            users: data.users.map((user) => (user.id === spec.params.id ? { ...user, status: spec.params.status } : user)),
          }));
          return spec.params.status;
        }
        case "USER_DELETE": {
          update((data) => ({ ...data, users: data.users.filter((user) => user.id !== spec.params.id) }));
          return undefined;
        }
        case "USER_PASSWORD_RESET": {
          const at = new Date().toLocaleString("zh-CN", { hour12: false });
          update((data) => ({
            ...data,
            audit: [{
              id: id("audit"),
              at,
              event: "管理员重置密码",
              actor: spec.params.id,
              ip: "本地",
              result: "success" as const,
            }, ...data.audit],
          }));
          return undefined;
        }
        case "USER_FORCE_LOGOUT": {
          // 会话数由服务端结算；本地置为未知而不是谎报 0。
          update((data) => ({
            ...data,
            users: data.users.map((user) => (user.id === spec.params.id ? { ...user, sessions: null } : user)),
          }));
          return undefined;
        }
        case "USER_ORGS_UPDATE": {
          update((data) => ({
            ...data,
            users: data.users.map((user) => (user.id === spec.params.id ? { ...user, orgIds: spec.params.orgIds } : user)),
          }));
          return spec.params.orgIds;
        }
        case "ROLE_CREATE": {
          const role: Role = {
            id: id("role"),
            name: spec.params.name,
            scope: spec.params.scope,
            members: 0,
            permissions: [],
            dataScope: "SELF",
            bindings: [],
          };
          update((data) => ({ ...data, roles: [...data.roles, role] }));
          return role;
        }
        case "ROLE_PERMISSIONS_SAVE": {
          update((data) => ({
            ...data,
            roles: data.roles.map((role) => (role.id === spec.params.id ? { ...role, permissions: spec.params.permissions } : role)),
          }));
          return spec.params.permissions;
        }
        case "ROLE_BINDING_ADD": {
          // 不递增 members：成员数是服务端聚合，本地无权伪造。
          update((data) => ({
            ...data,
            roles: data.roles.map((role) => (role.id === spec.params.roleId
              ? { ...role, bindings: [...role.bindings, { ...spec.params.binding, id: id("binding"), createdAt: "—" }] }
              : role)),
          }));
          return undefined;
        }
        case "ROLE_BINDING_REMOVE": {
          // 不递减 members，理由同上。
          update((data) => ({
            ...data,
            roles: data.roles.map((role) => (role.id === spec.params.roleId
              ? { ...role, bindings: role.bindings.filter((binding) => binding.id !== spec.params.bindingId) }
              : role)),
          }));
          return undefined;
        }
        case "ROLE_DATA_SCOPE": {
          update((data) => ({
            ...data,
            roles: data.roles.map((role) => (role.id === spec.params.roleId ? { ...role, dataScope: spec.params.scope } : role)),
          }));
          return spec.params.scope;
        }
        case "PERMISSION_CREATE": {
          const permission = { ...spec.params.input, id: id("perm"), roleCount: 0 };
          update((data) => ({ ...data, permissions: [...data.permissions, permission] }));
          return permission;
        }
        case "PERMISSION_DELETE": {
          update((data) => ({ ...data, permissions: data.permissions.filter((permission) => permission.id !== spec.params.id) }));
          return undefined;
        }
        case "IDP_CREATE": {
          const provider: Provider = {
            ...spec.params,
            status: "active",
            lastUsed: "", // 服务端记录，本地未知
            clientId: "", // 服务端配置，本地未知
            issuer: "",
            claims: "",
          };
          update((data) => ({ ...data, providers: [...data.providers, provider] }));
          return provider;
        }
        case "IDP_SAVE": {
          update((data) => ({
            ...data,
            providers: data.providers.map((provider) => (provider.key === spec.params.key ? { ...provider, ...spec.params.patch } : provider)),
          }));
          return spec.params.patch;
        }
        case "IDP_DELETE": {
          update((data) => ({ ...data, providers: data.providers.filter((provider) => provider.key !== spec.params.key) }));
          return undefined;
        }
        case "IDP_TEST": {
          // 测试连接只能由服务端执行；本地不做任何伪造成功。
          return undefined;
        }
        case "SCIM_TOKEN_CREATE": {
          const token: ScimToken = {
            id: id("token"),
            name: spec.params.name,
            prefix: "scim_local…", // 可预测占位，不是随机 hex
            lastUsed: "",
          };
          update((data) => ({ ...data, scimTokens: [token, ...data.scimTokens] }));
          return token;
        }
        case "SCIM_TOKEN_REVOKE": {
          update((data) => ({ ...data, scimTokens: data.scimTokens.filter((token) => token.id !== spec.params.id) }));
          return undefined;
        }
        case "WEBHOOK_CREATE": {
          const hook = { ...spec.params, id: id("webhook") };
          update((data) => ({ ...data, webhooks: [...data.webhooks, hook] }));
          return hook;
        }
        case "WEBHOOK_TOGGLE": {
          update((data) => ({
            ...data,
            webhooks: data.webhooks.map((hook) => (hook.id === spec.params.id ? { ...hook, status: spec.params.status } : hook)),
          }));
          return spec.params.status;
        }
        case "WEBHOOK_DELETE": {
          update((data) => ({ ...data, webhooks: data.webhooks.filter((hook) => hook.id !== spec.params.id) }));
          return undefined;
        }
        case "APP_CREATE": {
          const app = { ...spec.params, id: id("app") };
          update((data) => ({ ...data, apps: [...data.apps, app] }));
          return app;
        }
        case "APP_TOGGLE": {
          update((data) => ({
            ...data,
            apps: data.apps.map((app) => (app.id === spec.params.id ? { ...app, status: spec.params.status } : app)),
          }));
          return spec.params.status;
        }
        case "APP_DELETE": {
          update((data) => ({ ...data, apps: data.apps.filter((app) => app.id !== spec.params.id) }));
          return undefined;
        }
        case "BRANDING_SAVE": {
          update((data) => ({
            ...data,
            branding: { ...data.branding, ...spec.params.patch, draftVersion: data.branding.draftVersion + 1 },
          }));
          return spec.params.patch;
        }
        case "BRANDING_PUBLISH": {
          // 没有真实发布端点：只标记为本地预览，不伪造服务端发布时间。
          update((data) => ({ ...data, branding: { ...data.branding, publishedAt: "" } }));
          return undefined;
        }
        case "POLICY_SAVE": {
          update((data) => ({
            ...data,
            policies: {
              ...data.policies,
              ...spec.params.patch,
              version: data.policies.version + 1,
              password: { ...data.policies.password, ...(spec.params.patch.password || {}) },
              login: { ...data.policies.login, ...(spec.params.patch.login || {}) },
              ssoMfa: { ...data.policies.ssoMfa, ...(spec.params.patch.ssoMfa || {}) },
            },
          }));
          return spec.params.patch;
        }
        case "AUDIT_EXPORT": {
          const events = current().audit;
          const csv = ["时间,事件,操作者,来源 IP,结果", ...events.map((event) =>
            [event.at, event.event, event.actor, event.ip, event.result === "success" ? "成功" : "失败"].join(","))].join("\n");
          const url = URL.createObjectURL(new Blob([`\ufeff${csv}`], { type: "text/csv;charset=utf-8" }));
          const link = document.createElement("a");
          link.href = url;
          link.download = "audit.csv";
          link.click();
          URL.revokeObjectURL(url);
          return undefined;
        }
        default: {
          throw new Error(`未实现的本地写意图: ${(spec as WriteSpec).intent}`);
        }
      }
    },
  };
}
