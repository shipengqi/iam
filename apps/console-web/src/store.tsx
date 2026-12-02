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
import { resolveOrigins } from "./origins.ts";
import { toConsoleError, type ConsoleError } from "./console-error.ts";

type Theme = "light" | "dark";

const THEME_KEY = "iam_console_theme";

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
  error: ConsoleError | null;
  notice: Notice | null;
  notify: (text: string, tone?: Notice["tone"]) => void;
  dismissNotice: () => void;
  retry: () => void;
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
  const [error, setError] = useState<ConsoleError | null>(null);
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
      setError(null);
      return;
    }
    setLoading(true);
    setError(null);
    // 两阶段加载：roles 视图需要 users/orgs/permissions 做 ID→名称/code 反查，
    // 故先并行拉基础集合，再拉 bindings → roles。每步失败都保留 demo，不冒充真实。
    Promise.allSettled([
      api.loadOrgs(), api.loadUsers(), api.loadPermissions(),
      api.loadProviders(), api.loadScimTokens(), api.loadOverview(), api.loadApps(),
    ])
      .then(async (results) => {
        if (cancelled) return;
        const [orgs, users, permissions, providers, tokens, overview, apps] = results;
        const liveOrgs = orgs.status === "fulfilled" ? orgs.value : [];
        const liveUsers = users.status === "fulfilled" ? users.value : [];
        const livePerms = permissions.status === "fulfilled" ? permissions.value : [];
        // 依赖阶段：bindings 反查 users/orgs，roles 反查 permissions/bindings。
        let roles: PromiseSettledResult<ConsoleData["roles"]>;
        try {
          const liveBindings = await api.loadBindings(liveUsers, liveOrgs);
          roles = { status: "fulfilled", value: await api.loadRoles(livePerms, liveBindings) };
        } catch (reason) {
          roles = { status: "rejected", reason };
        }
        if (cancelled) return;
        setData((current) => ({
          ...current,
          orgs: orgs.status === "fulfilled" ? orgs.value : current.orgs,
          users: users.status === "fulfilled" ? users.value : current.users,
          providers: providers.status === "fulfilled" ? providers.value : current.providers,
          apps: apps.status === "fulfilled" ? apps.value : current.apps,
          scimTokens: tokens.status === "fulfilled" ? tokens.value : current.scimTokens,
          permissions: permissions.status === "fulfilled" ? permissions.value : current.permissions,
          roles: roles.status === "fulfilled" ? roles.value : current.roles,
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
        // 判定收在 resolveOrigins：失败时保留上一次来源（首次即 demo），
        // 绝不让演示数据冒充真实，也不把上一次真实数据误标成 demo。
        setOrigins((current) => resolveOrigins(current, {
          orgs, users, providers, scimTokens: tokens, permissions, roles, apps,
        }));
        const failed = [...results, roles].filter((result) => result.status === "rejected");
        if (failed.length) {
          const first = failed[0] as PromiseRejectedResult;
          setError(toConsoleError(first.reason));
        }
      })
      .catch((reason) => { if (!cancelled) setError(toConsoleError(reason)); })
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
    loading, error, notice, notify, dismissNotice: () => setNotice(null), retry: () => setAttempt((value) => value + 1),
    credential, closeCredential,
    ...createAdminActions({ write, data }),
  }), [data, origins, page, scope, theme, connected, connection, connect, disconnect, finishLogin, loading, error, notice, notify, credential, closeCredential, write]);

  return <ConsoleContext.Provider value={value}>{children}</ConsoleContext.Provider>;
}

export function useConsole(): ConsoleContextValue {
  const context = useContext(ConsoleContext);
  if (!context) throw new Error("useConsole 必须在 ConsoleProvider 内使用");
  return context;
}
