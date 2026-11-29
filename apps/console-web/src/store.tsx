// 控制台全局状态：演示数据 / 真实 admin API 双模式。
// 写 action 收进 write-actions.ts 的声明层；执行由 HttpWritePort / LocalWritePort 完成。
// 本文件只做装配，并如实记录每个集合的数据来源（live / demo）。

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { api, clearConnection, isConnected, readConnection, saveConnection } from "./api";
import type { Connection } from "./api";
import { demoData, demoOrigins } from "./data";
import type { ConsoleData, DataOrigins, PageKey } from "./data";
import { consoleMode, createConsoleEffects } from "./console-effects.ts";
import { createHttpWritePort } from "./http-write-port.ts";
import { createLocalWritePort } from "./local-write-port.ts";
import { createAdminWriteModule } from "./write-transaction.ts";
import type { Notice, OneTimeCredential } from "./write-ports.ts";
import { createAdminActions, type AdminWriteActions } from "./write-actions.ts";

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
  connect: (next: Connection) => Promise<void>;
  disconnect: () => void;
  loading: boolean;
  error: string | null;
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
  return error instanceof Error ? error.message : "操作失败，请重试";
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
  const [error, setError] = useState<string | null>(null);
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
        // 只有真正拿到服务端数据的集合才标 live；失败时保留上一次来源（首次即 demo），
        // 绝不让演示数据冒充真实，也不把上一次真实数据误标成 demo。
        setOrigins((current) => ({
          ...current,
          orgs: orgs.status === "fulfilled" ? "live" : current.orgs,
          users: users.status === "fulfilled" ? "live" : current.users,
          providers: providers.status === "fulfilled" ? "live" : current.providers,
          scimTokens: tokens.status === "fulfilled" ? "live" : current.scimTokens,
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

  const notify = useCallback((text: string, tone: Notice["tone"] = "info") => {
    setNotice({ text, tone, code: "CONSOLE_NOTICE" });
  }, []);
  const closeCredential = useCallback(() => setCredential(null), []);

  // 深模块装配：两个 WritePort 是唯一执行入口；模式来源绑定 localStorage 连接状态。
  const write = useMemo(
    () => createAdminWriteModule({
      mode: consoleMode,
      effects: createConsoleEffects(setAttempt, setNotice, setCredential),
      http: createHttpWritePort(api),
      local: createLocalWritePort({ current: () => dataRef.current, update: setData }),
    }),
    [],
  );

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
    data, origins, page, setPage, scope, setScope,
    theme, toggleTheme: () => setTheme((current) => (current === "dark" ? "light" : "dark")),
    connected, connection, connect, disconnect,
    loading, error, notice, notify, dismissNotice: () => setNotice(null), retry: () => setAttempt((value) => value + 1),
    credential, closeCredential,
    ...createAdminActions({ write, data }),
  }), [data, origins, page, scope, theme, connected, connection, connect, disconnect, loading, error, notice, notify, credential, closeCredential, write]);

  return <ConsoleContext.Provider value={value}>{children}</ConsoleContext.Provider>;
}

export function useConsole(): ConsoleContextValue {
  const context = useContext(ConsoleContext);
  if (!context) throw new Error("useConsole 必须在 ConsoleProvider 内使用");
  return context;
}
