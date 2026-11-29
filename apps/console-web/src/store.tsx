// 控制台全局状态：演示数据 / 真实 admin API 双模式，统一动作与反馈。

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { api, clearConnection, isConnected, readConnection, saveConnection } from "./api";
import type { Connection } from "./api";
import { demoData } from "./data";
import type { AppItem, Branding, ConsoleData, PageKey, Permission, Policies, Provider, Role, RoleBinding, ScimToken, User, Webhook } from "./data";

type Theme = "light" | "dark";
type NoticeTone = "info" | "success" | "error";
interface Notice { text: string; tone: NoticeTone }

const THEME_KEY = "iam_console_theme";

interface ConsoleContextValue {
  data: ConsoleData;
  page: PageKey;
  setPage: (page: PageKey) => void;
  scope: string | null;
  setScope: (scope: string | null) => void;
  theme: Theme;
  toggleTheme: () => void;
  connected: boolean;
  connection: Connection;
  connect: (next: Connection) => Promise<void>;
  disconnect: () => void;
  loading: boolean;
  error: string | null;
  notice: Notice | null;
  notify: (text: string, tone?: NoticeTone) => void;
  dismissNotice: () => void;
  retry: () => void;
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

const ConsoleContext = createContext<ConsoleContextValue | null>(null);

function initialTheme(): Theme {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch { /* localStorage 不可用时退回系统主题 */ }
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "操作失败，请重试";
}

export function ConsoleProvider({ children }: { children: ReactNode }) {
  const [data, setData] = useState<ConsoleData>(demoData);
  const [page, setPage] = useState<PageKey>("overview");
  const [scope, setScope] = useState<string | null>(null);
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const [connected, setConnected] = useState(isConnected);
  const [connection, setConnection] = useState<Connection>(readConnection);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    document.documentElement.dataset.iamTheme = theme;
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem(THEME_KEY, theme); } catch { /* 忽略 */ }
  }, [theme]);

  useEffect(() => {
    let cancelled = false;
    if (!connected) {
      setData(demoData());
      setLoading(false);
      setError(null);
      return;
    }
    setLoading(true);
    setError(null);
    Promise.allSettled([api.loadOrgs(), api.loadUsers(), api.loadProviders(), api.loadScimTokens(), api.loadOverview()])
      .then((results) => {
        if (cancelled) return;
        const [orgs, users, providers, tokens, overview] = results;
        setData((current) => ({
          ...current,
          orgs: orgs.status === "fulfilled" ? orgs.value : current.orgs,
          users: users.status === "fulfilled" ? users.value : current.users,
          providers: providers.status === "fulfilled" ? providers.value : current.providers,
          scimTokens: tokens.status === "fulfilled" ? tokens.value : current.scimTokens,
          tenant: { ...current.tenant, key: readConnection().tenant },
          audit: overview.status === "fulfilled"
            ? [
                ...current.audit.slice(0, 1),
                ...overview.value.trends.slice(-2).map((trend, index) => ({
                  id: `trend-${index}`, at: trend.date, event: "审计事件汇总", actor: "—", ip: "—", result: "success" as const,
                })),
              ]
            : current.audit,
        }));
        const failed = results.filter((result) => result.status === "rejected");
        if (failed.length) {
          const first = failed[0] as PromiseRejectedResult;
          setError(errorMessage(first.reason));
        }
      })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [connected, attempt]);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 4200);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const notify = useCallback((text: string, tone: NoticeTone = "info") => setNotice({ text, tone }), []);

  // 有真实端点时调用后端，否则只更新本地视图并明确提示后端缺口。
  const mutate = useCallback(async (label: string, live: (() => Promise<unknown>) | null, local: () => void) => {
    try {
      if (connected && live) {
        await live();
        setAttempt((value) => value + 1);
        notify(`${label}成功`, "success");
      } else {
        local();
        if (connected) notify(`${label}：后端尚未提供该接口，已更新本地视图`, "info");
        else notify(`${label}成功`, "success");
      }
    } catch (cause) {
      notify(`${label}失败：${errorMessage(cause)}`, "error");
    }
  }, [connected, notify]);

  const connect = useCallback(async (next: Connection) => {
    if (!next.token.trim()) {
      clearConnection();
      setConnection(readConnection());
      setConnected(false);
      notify("未填写 Token，继续使用演示数据", "info");
      return;
    }
    saveConnection(next);
    setConnection(readConnection());
    setConnected(true);
    setAttempt((value) => value + 1);
    notify("已连接 admin API，正在加载真实数据", "success");
  }, [notify]);

  const disconnect = useCallback(() => {
    clearConnection();
    setConnection(readConnection());
    setConnected(false);
    notify("已切换回演示数据", "info");
  }, [notify]);

  const value = useMemo<ConsoleContextValue>(() => ({
    data, page, setPage, scope, setScope,
    theme, toggleTheme: () => setTheme((current) => (current === "dark" ? "light" : "dark")),
    connected, connection, connect, disconnect,
    loading, error, notice, notify, dismissNotice: () => setNotice(null), retry: () => setAttempt((value) => value + 1),
    addOrg: (input) => {
      void mutate("创建组织", connected ? () => api.createOrg(input) : null, () => {
        const id = `o${Date.now()}`;
        setData((current) => ({ ...current, orgs: [...current.orgs, {
          id, name: input.name, code: input.code, parentId: input.parentId || null,
          path: input.parentId ? `${current.orgs.find((org) => org.id === input.parentId)?.path || "/1"}/${id}` : `/1/${id}`,
          memberCount: 0, bindingCount: 0, status: "active" as const,
        }] }));
      });
    },
    removeOrg: (id) => {
      void mutate("删除组织", connected ? () => api.deleteOrg(id) : null, () => {
        setData((current) => ({ ...current, orgs: current.orgs.filter((org) => org.id !== id && org.parentId !== id) }));
      });
    },
    addUser: (input) => {
      void mutate("创建用户", connected ? () => api.createUser({
        username: input.username, password: input.password, displayName: input.name,
        email: input.email, orgIds: input.orgIds,
      }) : null, () => {
        const user: User = {
          id: `u_${Math.random().toString(16).slice(2, 6)}`,
          name: input.name, username: input.username, status: "active", orgIds: input.orgIds,
          phone: "—", email: input.email, lastLogin: "—", mfa: false, sessions: 0, roles: [],
        };
        setData((current) => ({ ...current, users: [user, ...current.users] }));
      });
    },
    toggleUserStatus: (id) => {
      const current = data.users.find((user) => user.id === id);
      const status = current?.status === "active" ? "disabled" : "active";
      void mutate(status === "active" ? "启用账号" : "停用账号", connected ? () => api.setUserStatus(id, status) : null, () => {
        setData((state) => ({ ...state, users: state.users.map((user) => (user.id === id ? { ...user, status } : user)) }));
      });
    },
    removeUser: (id) => {
      void mutate("删除用户", connected ? () => api.deleteUser(id) : null, () => {
        setData((current) => ({ ...current, users: current.users.filter((user) => user.id !== id) }));
      });
    },
    resetPassword: (id) => {
      void mutate("重置密码", null, () => {
        setData((current) => ({ ...current, audit: [{
          id: `rp-${Date.now()}`, at: "刚刚", event: "管理员重置密码", actor: id, ip: "console", result: "success" as const,
        }, ...current.audit] }));
      });
    },
    forceLogout: (id) => {
      void mutate("强制下线", null, () => {
        setData((current) => ({ ...current, users: current.users.map((user) => (user.id === id ? { ...user, sessions: 0 } : user)) }));
      });
    },
    assignUserOrgs: (id, orgIds) => {
      void mutate("更新组织归属", connected ? () => api.setUserOrgs(id, orgIds) : null, () => {
        setData((current) => ({ ...current, users: current.users.map((user) => (user.id === id ? { ...user, orgIds } : user)) }));
      });
    },
    addRole: (name, roleScope) => {
      void mutate("创建角色", null, () => {
        const role: Role = { id: `r${Date.now()}`, name, scope: roleScope, members: 0, permissions: [], dataScope: "SELF", bindings: [] };
        setData((current) => ({ ...current, roles: [...current.roles, role] }));
      });
    },
    saveRolePermissions: (id, permissions) => {
      void mutate("保存权限", null, () => {
        setData((current) => ({ ...current, roles: current.roles.map((role) => (role.id === id ? { ...role, permissions } : role)) }));
      });
    },
    addRoleBinding: (roleId, binding) => {
      void mutate("添加成员", null, () => {
        setData((current) => ({ ...current, roles: current.roles.map((role) => (role.id === roleId
          ? { ...role, members: role.members + 1, bindings: [...role.bindings, { ...binding, id: `b${Date.now()}` }] }
          : role)) }));
      });
    },
    removeRoleBinding: (roleId, bindingId) => {
      void mutate("移除成员", null, () => {
        setData((current) => ({ ...current, roles: current.roles.map((role) => (role.id === roleId
          ? { ...role, members: role.members - 1, bindings: role.bindings.filter((binding) => binding.id !== bindingId) }
          : role)) }));
      });
    },
    setRoleDataScope: (roleId, roleScope) => {
      void mutate("更新数据范围", null, () => {
        setData((current) => ({ ...current, roles: current.roles.map((role) => (role.id === roleId ? { ...role, dataScope: roleScope } : role)) }));
      });
    },
    addPermission: (input) => {
      void mutate("创建权限", null, () => {
        setData((current) => ({ ...current, permissions: [...current.permissions, { ...input, id: `p${Date.now()}`, roleCount: 0 }] }));
      });
    },
    removePermission: (id) => {
      void mutate("删除权限", null, () => {
        setData((current) => ({ ...current, permissions: current.permissions.filter((permission) => permission.id !== id) }));
      });
    },
    addProvider: (input) => {
      void mutate("添加身份来源", null, () => {
        const provider: Provider = { ...input, status: "active", lastUsed: "—", clientId: "—", issuer: "—", claims: "—" };
        setData((current) => ({ ...current, providers: [...current.providers, provider] }));
      });
    },
    saveProvider: (key, patch) => {
      void mutate("保存配置", connected ? () => api.updateProvider(key, {
        ...(patch.name ? { name: patch.name } : {}),
        ...(patch.status ? { status: patch.status } : {}),
      }) : null, () => {
        setData((current) => ({ ...current, providers: current.providers.map((provider) => (provider.key === key ? { ...provider, ...patch } : provider)) }));
      });
    },
    removeProvider: (key) => {
      void mutate("删除身份来源", connected ? () => api.deleteProvider(key) : null, () => {
        setData((current) => ({ ...current, providers: current.providers.filter((provider) => provider.key !== key) }));
      });
    },
    testProvider: (key) => mutate("测试连接", null, () => {
      notify(`已向「${key}」发送测试请求（后端测试连接接口待补齐）`, "info");
    }),
    addScimToken: (name) => {
      void mutate("创建 Token", connected ? () => api.createScimToken(name) : null, () => {
        const token: ScimToken = { id: `s${Date.now()}`, name, prefix: `scim_${Math.random().toString(16).slice(2, 6)}…`, lastUsed: "从未使用" };
        setData((current) => ({ ...current, scimTokens: [token, ...current.scimTokens] }));
      });
    },
    removeScimToken: (id) => {
      void mutate("吊销 Token", connected ? () => api.revokeScimToken(id) : null, () => {
        setData((current) => ({ ...current, scimTokens: current.scimTokens.filter((token) => token.id !== id) }));
      });
    },
    addWebhook: (input) => {
      void mutate("添加 Webhook", null, () => {
        setData((current) => ({ ...current, webhooks: [...current.webhooks, { ...input, id: `w${Date.now()}` }] }));
      });
    },
    toggleWebhook: (id) => {
      void mutate("更新 Webhook", null, () => {
        setData((current) => ({ ...current, webhooks: current.webhooks.map((hook) => (hook.id === id
          ? { ...hook, status: hook.status === "active" ? "disabled" : "active" } : hook)) }));
      });
    },
    removeWebhook: (id) => {
      void mutate("删除 Webhook", null, () => {
        setData((current) => ({ ...current, webhooks: current.webhooks.filter((hook) => hook.id !== id) }));
      });
    },
    addApp: (input) => {
      void mutate("注册应用", null, () => {
        setData((current) => ({ ...current, apps: [...current.apps, { ...input, id: `a${Date.now()}` }] }));
      });
    },
    toggleApp: (id) => {
      void mutate("更新应用", null, () => {
        setData((current) => ({ ...current, apps: current.apps.map((app) => (app.id === id
          ? { ...app, status: app.status === "active" ? "disabled" : "active" } : app)) }));
      });
    },
    removeApp: (id) => {
      void mutate("删除应用", null, () => {
        setData((current) => ({ ...current, apps: current.apps.filter((app) => app.id !== id) }));
      });
    },
    updateBranding: (patch) => {
      void mutate("保存草稿", null, () => {
        setData((current) => ({ ...current, branding: { ...current.branding, ...patch, draftVersion: current.branding.draftVersion + 1 } }));
      });
    },
    publishBranding: () => {
      void mutate("发布品牌", null, () => {
        setData((current) => ({ ...current, branding: { ...current.branding, publishedAt: "刚刚" } }));
      });
    },
    savePolicies: (patch) => {
      void mutate("保存策略", null, () => {
        setData((current) => ({ ...current, policies: {
          ...current.policies, ...patch, version: current.policies.version + 1,
          password: { ...current.policies.password, ...(patch.password || {}) },
          login: { ...current.policies.login, ...(patch.login || {}) },
          ssoMfa: { ...current.policies.ssoMfa, ...(patch.ssoMfa || {}) },
        } }));
      });
    },
    exportAudit: () => mutate("导出审计", null, () => {
      const csv = ["时间,事件,操作者,来源 IP,结果", ...data.audit.map((event) =>
        [event.at, event.event, event.actor, event.ip, event.result === "success" ? "成功" : "失败"].join(","))].join("\n");
      const url = URL.createObjectURL(new Blob([`\ufeff${csv}`], { type: "text/csv;charset=utf-8" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = "audit.csv";
      link.click();
      URL.revokeObjectURL(url);
    }),
  }), [data, page, scope, theme, connected, connection, connect, disconnect, loading, error, notice, notify, mutate]);

  return <ConsoleContext.Provider value={value}>{children}</ConsoleContext.Provider>;
}

export function useConsole(): ConsoleContextValue {
  const context = useContext(ConsoleContext);
  if (!context) throw new Error("useConsole 必须在 ConsoleProvider 内使用");
  return context;
}
