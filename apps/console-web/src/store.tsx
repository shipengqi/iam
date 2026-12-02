// 控制台全局状态：演示数据 / 真实 admin API 双模式。
// 写 action 收进 write-actions.ts 的声明层；执行由 HttpWritePort / LocalWritePort 完成。
// 本文件只做装配，并如实记录每个集合的数据来源（live / demo）。

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { api, isConnected, readConnection, saveConnection } from "./api.ts";
import type { Connection } from "./api.ts";
import { completeLogin, isCallback, login as oidcLogin, logout as oidcLogout } from "./oidc.ts";
import { demoData, demoOrigins } from "./data.ts";
import type { ConsoleData, DataOrigins, PageKey } from "./data.ts";
import { consoleMode, createConsoleEffects } from "./console-effects.ts";
import { createHttpWritePort } from "./http-write-port.ts";
import { createLocalWritePort } from "./local-write-port.ts";
import { createAdminWriteModule } from "./write-transaction.ts";
import type { Notice, OneTimeCredential } from "./write-ports.ts";
import { createAdminActions, type AdminWriteActions } from "./write-actions.ts";
import { resolveLoadErrors, resolveOrigins } from "./origins.ts";
import type { LoadedCollection, LoadErrors, OriginLoadResults } from "./origins.ts";
import { toConsoleError } from "./console-error.ts";

type Theme = "light" | "dark";

const THEME_KEY = "iam_console_theme";

const BASE_COLLECTIONS = ["orgs", "users", "permissions", "providers", "scimTokens", "apps", "audit"] as const;
const LOADED_COLLECTIONS: readonly LoadedCollection[] = [
  "orgs", "users", "permissions", "providers", "scimTokens", "apps", "audit", "roles",
];

export interface ConsoleContextValue extends AdminWriteActions {
  data: ConsoleData;
  /** 每个集合的数据来源：页面按此渲染「演示数据」标识，而不是用 connected 冒充真实。 */
  origins: DataOrigins;
  page: PageKey;
  setPage: (page: PageKey) => void;
  scope: string | null;
  setScope: (scope: string | null) => void;
  theme: Theme;
  toggleTheme: () => void;
  connected: boolean;
  connection: Connection;
  /** 触发 OIDC 登录（跳托管登录页）；成功后回调换 token 并刷新状态。 */
  connect: (next?: Connection) => Promise<void>;
  /** OIDC 登出：清本地 token + 跳 end_session 撤销服务端凭据。 */
  disconnect: () => void;
  /** 由回调页面调用：完成 code→token 换发并刷新状态。 */
  finishLogin: () => Promise<void>;
  loading: boolean;
  errors: LoadErrors;
  /** 只重试指定集合的加载；其它集合的错误与数据不受影响。 */
  retryCollection: (collection: LoadedCollection) => void;
  notice: Notice | null;
  notify: (text: string, tone?: Notice["tone"]) => void;
  dismissNotice: () => void;
  credential: OneTimeCredential | null;
  closeCredential: () => void;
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
  return toConsoleError(error).message;
}

export function ConsoleProvider({ children }: { children: ReactNode }) {
  const [data, setData] = useState<ConsoleData>(demoData);
  const [origins, setOrigins] = useState<DataOrigins>(demoOrigins);
  const [page, setPage] = useState<PageKey>("overview");
  const [scope, setScope] = useState<string | null>(null);
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const [connected, setConnected] = useState(isConnected);
  const [connection, setConnection] = useState<Connection>(readConnection);
  const [loading, setLoading] = useState(false);
  const [errors, setErrors] = useState<LoadErrors>({});
  const retryOnlyRef = useRef<LoadedCollection[]>([]);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [credential, setCredential] = useState<OneTimeCredential | null>(null);
  const [attempt, setAttempt] = useState(0);

  // local adapter 需要读取最新快照（导出 CSV 等），但 module 只装配一次。
  const dataRef = useRef(data);
  dataRef.current = data;

  useEffect(() => {
    document.documentElement.dataset.iamTheme = theme;
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem(THEME_KEY, theme); } catch { /* 忽略 */ }
  }, [theme]);

  useEffect(() => {
    let cancelled = false;
    if (!connected) {
      setData(demoData());
      setOrigins(demoOrigins());
      setLoading(false);
      setErrors({});
      return;
    }
    // retryCollection 只把目标集合放进一次性 ref；写路径的 attempt 递增仍然全量重载。
    const targets = retryOnlyRef.current.length ? retryOnlyRef.current : LOADED_COLLECTIONS;
    retryOnlyRef.current = [];
    const base = BASE_COLLECTIONS.filter((collection) => targets.includes(collection));
    setLoading(true);
    setErrors((current) => {
      const next = { ...current };
      for (const collection of targets) delete next[collection];
      return next;
    });
    const settled = Promise.allSettled(base.map((collection) => {
      switch (collection) {
        case "orgs": return api.loadOrgs();
        case "users": return api.loadUsers();
        case "permissions": return api.loadPermissions();
        case "providers": return api.loadProviders();
        case "scimTokens": return api.loadScimTokens();
        case "apps": return api.loadApps();
        case "audit": return api.loadOverview();
      }
    }));
    settled
      .then(async (results) => {
        if (cancelled) return;
        const by = {} as Partial<Record<(typeof BASE_COLLECTIONS)[number], PromiseSettledResult<never>>>;
        base.forEach((collection, index) => { by[collection] = results[index] as PromiseSettledResult<never>; });
        const valueOf = <T,>(result: PromiseSettledResult<never> | undefined, fallback: T): T =>
          result?.status === "fulfilled" ? (result.value as T) : fallback;
        const snapshot = dataRef.current;
        const liveOrgs = valueOf(by.orgs, snapshot.orgs);
        const liveUsers = valueOf(by.users, snapshot.users);
        const livePerms = valueOf(by.permissions, snapshot.permissions);
        let roles: PromiseSettledResult<ConsoleData["roles"]> | undefined;
        if (targets.includes("roles")) {
          try {
            const bindings = await api.loadBindings(liveUsers, liveOrgs);
            roles = { status: "fulfilled", value: await api.loadRoles(livePerms, bindings) };
          } catch (reason) {
            roles = { status: "rejected", reason };
          }
        }
        if (cancelled) return;
        const overview = by.audit;
        setData((current) => ({
          ...current,
          ...(by.orgs?.status === "fulfilled" ? { orgs: by.orgs.value as ConsoleData["orgs"] } : {}),
          ...(by.users?.status === "fulfilled" ? { users: by.users.value as ConsoleData["users"] } : {}),
          ...(by.providers?.status === "fulfilled" ? { providers: by.providers.value as ConsoleData["providers"] } : {}),
          ...(by.apps?.status === "fulfilled" ? { apps: by.apps.value as ConsoleData["apps"] } : {}),
          ...(by.scimTokens?.status === "fulfilled" ? { scimTokens: by.scimTokens.value as ConsoleData["scimTokens"] } : {}),
          ...(by.permissions?.status === "fulfilled" ? { permissions: by.permissions.value as ConsoleData["permissions"] } : {}),
          ...(roles?.status === "fulfilled" ? { roles: roles.value } : {}),
          tenant: { ...current.tenant, key: readConnection().tenant },
          ...(overview?.status === "fulfilled" ? {
            audit: [
              ...current.audit.slice(0, 1),
              ...(overview.value as { trends: { date: string }[] }).trends.slice(-2).map((trend, index) => ({
                id: `trend-${index}`, at: trend.date, event: "审计事件汇总", actor: "—", ip: "—", result: "success" as const,
              })),
            ],
          } : {}),
        }));
        const loads: OriginLoadResults = {};
        base.forEach((collection, index) => { (loads as unknown as Record<string, unknown>)[collection] = results[index]; });
        if (roles) loads.roles = roles;
        setOrigins((current) => resolveOrigins(current, loads));
        setErrors((current) => ({ ...current, ...resolveLoadErrors(loads) }));
      })
      .catch((reason) => {
        if (!cancelled) setErrors((current) => ({ ...current, audit: toConsoleError(reason, "CONSOLE_LOAD_FAILED") }));
      })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [connected, attempt]);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 4200);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const notify = useCallback((text: string, tone: Notice["tone"] = "info") => {
    setNotice({ text, tone, code: "CONSOLE_NOTICE" });
  }, []);
  const closeCredential = useCallback(() => setCredential(null), []);

  // 深模块装配：两个 WritePort 是唯一执行入口；模式来源绑定 localStorage 连接状态。
  const write = useMemo(
    () => createAdminWriteModule({
      mode: consoleMode,
      effects: createConsoleEffects(setAttempt, setNotice, setCredential),
      http: createHttpWritePort(api, (code) => {
        // live 模式 permissions 已加载为后端实体（id 为 UUID、code 为业务码）；
        // 把 UI 勾选的 code 解析成 id 提交。demo 模式下映射为空则原样透传。
        const match = dataRef.current.permissions.find((p) => p.code === code || p.id === code);
        return match?.id;
      }),
      local: createLocalWritePort({ current: () => dataRef.current, update: setData }),
    }),
    [],
  );

  const connect = useCallback(async (next?: Connection) => {
    // 登录完全委托 pages-web：保存非凭据配置后跳授权页；token 由回调换发。
    if (next) saveConnection(next);
    try {
      await oidcLogin();
    } catch (err) {
      notify(`登录跳转失败：${errorMessage(err)}`, "error");
    }
  }, [notify]);

  const disconnect = useCallback(() => {
    // OIDC 登出：清本地会话 + 跳 end_session 撤销服务端凭据与 SSO Cookie。
    oidcLogout();
  }, []);

  const finishLogin = useCallback(async () => {
    try {
      await completeLogin();
      setConnection(readConnection());
      setConnected(true);
      setAttempt((value) => value + 1);
      notify("登录成功，正在加载真实数据", "success");
    } catch (err) {
      notify(`登录失败：${errorMessage(err)}`, "error");
    }
  }, [notify]);

  // 授权回调：URL 带 code/state 时自动完成换发（回调页会跳回 console 根路径）。
  useEffect(() => {
    if (isCallback()) void finishLogin();
  }, [finishLogin]);

  const value = useMemo<ConsoleContextValue>(() => ({
    data, origins, page, setPage, scope, setScope,
    theme, toggleTheme: () => setTheme((current) => (current === "dark" ? "light" : "dark")),
    connected, connection, connect, disconnect, finishLogin,
    loading, errors, retryCollection: (collection) => {
      retryOnlyRef.current = [collection];
      setAttempt((value) => value + 1);
    }, notice, notify, dismissNotice: () => setNotice(null),
    credential, closeCredential,
    ...createAdminActions({ write, data }),
  }), [data, origins, page, scope, theme, connected, connection, connect, disconnect, finishLogin, loading, errors, notice, notify, credential, closeCredential, write]);

  return <ConsoleContext.Provider value={value}>{children}</ConsoleContext.Provider>;
}

export function useConsole(): ConsoleContextValue {
  const context = useContext(ConsoleContext);
  if (!context) throw new Error("useConsole 必须在 ConsoleProvider 内使用");
  return context;
}
