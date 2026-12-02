// 控制台全局状态：演示数据 / 真实 admin API 双模式。
// 写 action 收进 write-actions.ts 的声明层；执行由 HttpWritePort / LocalWritePort 完成。
// 本文件只做装配，并如实记录每个集合的数据来源（live / demo）。

import { createContext, useCallback, useContext, useEffect, useMemo, useReducer, useRef, useState } from "react";
import type { ReactNode } from "react";
import {
  applyTheme, createThemeStorage, resolveTheme, watchSystemTheme,
  type ResolvedTheme, type ThemeMode,
} from "@iam/ui";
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
import { createOrgDirectory, type OrgDirectory } from "./org-directory.ts";
import {
  declaredErrors, initialRetryState, loadPlan, retryReducer, type CollectionErrors,
} from "./collections.ts";

const themeStore = createThemeStorage("iam_console_theme");

const BASE_COLLECTIONS = ["orgs", "users", "permissions", "providers", "scimTokens", "apps", "audit"] as const;

export interface ConsoleContextValue extends AdminWriteActions {
  data: ConsoleData;
  /** 每个集合的数据来源：页面按此渲染「演示数据」标识，而不是用 connected 冒充真实。 */
  origins: DataOrigins;
  page: PageKey;
  setPage: (page: PageKey) => void;
  scope: string | null;
  setScope: (scope: string | null) => void;
  /** 当前实际呈现的主题；模式为 system 时随系统偏好变化。 */
  theme: ResolvedTheme;
  themeMode: ThemeMode;
  setThemeMode: (mode: ThemeMode) => void;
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
  /** 一次重试覆盖声明的全部集合；其它集合的错误与数据不受影响。 */
  retryCollections: (collections: readonly LoadedCollection[]) => void;
  notice: Notice | null;
  notify: (text: string, tone?: Notice["tone"]) => void;
  dismissNotice: () => void;
  credential: OneTimeCredential | null;
  closeCredential: () => void;
}

const ConsoleContext = createContext<ConsoleContextValue | null>(null);

function errorMessage(error: unknown): string {
  return toConsoleError(error).message;
}

export function ConsoleProvider({ children }: { children: ReactNode }) {
  const [data, setData] = useState<ConsoleData>(demoData);
  const [origins, setOrigins] = useState<DataOrigins>(demoOrigins);
  const [page, setPage] = useState<PageKey>("overview");
  const [scope, setScope] = useState<string | null>(null);
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => themeStore.read());
  const [resolved, setResolved] = useState<ResolvedTheme>(() => resolveTheme(themeStore.read()));
  const [connected, setConnected] = useState(isConnected);
  const [connection, setConnection] = useState<Connection>(readConnection);
  const [loading, setLoading] = useState(false);
  const [errors, setErrors] = useState<LoadErrors>({});
  const [retryState, dispatchRetry] = useReducer(retryReducer, initialRetryState);
  const { attempt } = retryState;
  const [notice, setNotice] = useState<Notice | null>(null);
  const [credential, setCredential] = useState<OneTimeCredential | null>(null);

  // local adapter 需要读取最新快照（导出 CSV 等），但 module 只装配一次。
  const dataRef = useRef(data);
  dataRef.current = data;

  // 主题模式持久化 + system 模式跟随：与 pages-web 共用 @iam/ui 的解析/存储适配。
  useEffect(() => {
    themeStore.write(themeMode);
    const next = applyTheme(themeMode, data.branding);
    setResolved(next);
    return watchSystemTheme((theme) => {
      if (themeMode === "system") {
        setResolved(theme);
        applyTheme("system", data.branding);
      }
    });
  }, [themeMode, data.branding]);

  useEffect(() => {
    let cancelled = false;
    if (!connected) {
      setData(demoData());
      setOrigins(demoOrigins());
      setLoading(false);
      setErrors({});
      dispatchRetry({ kind: "load" });
      return;
    }
    // 重试计划只在 attempt / connected 变化时消费一次；清空目标不会重跑本 effect。
    const plan = loadPlan(retryState);
    dispatchRetry({ kind: "load" });
    const base = BASE_COLLECTIONS.filter((collection) => plan.includes(collection));
    setLoading(true);
    setErrors((current) => {
      const next = { ...current };
      for (const collection of plan) delete next[collection];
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
        if (plan.includes("roles")) {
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
      effects: createConsoleEffects(() => dispatchRetry({ kind: "invalidate" }), setNotice, setCredential),
      http: createHttpWritePort(api, (code) => {
        // live 模式 permissions 已加载为后端实体（id 为 UUID、code 为业务码）；
        // 把 UI 勾选的 code 解析成 id 提交。demo 模式下映射为空则原样透传。
        const match = dataRef.current.permissions.find((p) => p.code === code || p.id === code);
        return match?.id;
      }),
      local: createLocalWritePort({ current: () => dataRef.current, update: setData }),
    }),
    [dispatchRetry],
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
      dispatchRetry({ kind: "invalidate" });
      notify("登录成功，正在加载真实数据", "success");
    } catch (err) {
      notify(`登录失败：${errorMessage(err)}`, "error");
    }
  }, [dispatchRetry, notify]);

  // 授权回调：URL 带 code/state 时自动完成换发（回调页会跳回 console 根路径）。
  useEffect(() => {
    if (isCallback()) void finishLogin();
  }, [finishLogin]);

  const value = useMemo<ConsoleContextValue>(() => ({
    data, origins, page, setPage, scope, setScope,
    theme: resolved, themeMode, setThemeMode,
    connected, connection, connect, disconnect, finishLogin,
    loading, errors, retryCollections: (collections) => dispatchRetry({ kind: "retry", collections }),
    notice, notify, dismissNotice: () => setNotice(null),
    credential, closeCredential,
    ...createAdminActions({ write, data }),
  }), [data, origins, page, scope, resolved, themeMode, connected, connection, connect, disconnect, finishLogin, loading, errors, dispatchRetry, notice, notify, credential, closeCredential, write]);

  return <ConsoleContext.Provider value={value}>{children}</ConsoleContext.Provider>;
}

export function useConsole(): ConsoleContextValue {
  const context = useContext(ConsoleContext);
  if (!context) throw new Error("useConsole 必须在 ConsoleProvider 内使用");
  return context;
}

/** 组织目录的唯一装配点：同一份 orgs 只构造一次，所有页面共用同一棵树。 */
export function useOrgDirectory(): OrgDirectory {
  const { data } = useConsole();
  return useMemo(() => createOrgDirectory(data.orgs), [data.orgs]);
}

export interface CollectionView {
  loading: boolean;
  /** 只含本页声明集合的错误，逐集合保留。 */
  errors: CollectionErrors;
  retry: () => void;
}

/** 页面只声明依赖集合，不再自己拼 error pick 与 retry 序列。 */
export function useCollections(collections: readonly LoadedCollection[]): CollectionView {
  const { loading, errors, retryCollections } = useConsole();
  return {
    loading,
    errors: declaredErrors(errors, collections),
    retry: () => retryCollections(collections),
  };
}
