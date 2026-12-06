import { t } from "./i18n/index.ts";
// 控制台全局状态：仅消费真实 admin API 数据。
// 写 action 收进 write-actions.ts 的声明层；执行由 HttpWritePort 完成。
// 本文件只做装配，并如实记录每个集合的数据来源（live / unavailable）。

import { createContext, useCallback, useContext, useEffect, useMemo, useReducer, useRef, useState } from "react";
import type { ReactNode } from "react";
import {
  applyTheme, createThemeStorage, resolveTheme, watchSystemTheme,
  type ResolvedTheme, type ThemeMode,
} from "@iam/ui";
import { api, isConnected, readConnection } from "./api.ts";
import type { Connection } from "./api.ts";
import { login as oidcLogin, logout as oidcLogout } from "./oidc.ts";
import { emptyData, emptyOrigins } from "./data.ts";
import type { ConsoleData, DataOrigins, PageKey } from "./data.ts";
import { createConsoleEffects } from "./console-effects.ts";
import { createHttpWritePort } from "./http-write-port.ts";
import { createAdminWriteModule } from "./write-transaction.ts";
import type { Notice, OneTimeCredential } from "./write-ports.ts";
import { createAdminActions, type AdminWriteActions } from "./write-actions.ts";
import type { LoadedCollection, LoadErrors } from "./origins.ts";
import { createConsoleReadModule } from "./console-read.ts";
import { toConsoleError } from "./console-error.ts";
import { createOrgDirectory, type OrgDirectory } from "./org-directory.ts";
import {
  declaredErrors, initialRetryState, loadPlan, retryReducer, type CollectionErrors,
} from "./collections.ts";
import {
  beginCollectionLoading, clearCollectionLoading, endCollectionLoading, useCollectionLoading,
} from "./collection-loading.ts";

const themeStore = createThemeStorage("iam_console_theme");

// 唯一的读取生命周期；React 只消费一次 load 的结果。
const consoleRead = createConsoleReadModule(api);

export interface ConsoleContextValue extends AdminWriteActions {
  data: ConsoleData;
  /** 每个集合的数据来源：页面按此渲染「暂无数据」标识，而不是用 connected 冒充真实。 */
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
  connect: () => Promise<void>;
  /** OIDC 登出：清本地 token + 跳 end_session 撤销服务端凭据。 */
  disconnect: () => void;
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
  const [data, setData] = useState<ConsoleData>(() => emptyData(readConnection().tenant));
  const [origins, setOrigins] = useState<DataOrigins>(emptyOrigins);
  const [page, setPage] = useState<PageKey>("overview");
  const [scope, setScope] = useState<string | null>(null);
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => themeStore.read());
  const [resolved, setResolved] = useState<ResolvedTheme>(() => resolveTheme(themeStore.read()));
  const [connected] = useState(isConnected);
  const [connection] = useState<Connection>(readConnection);
  const [errors, setErrors] = useState<LoadErrors>({});
  const [retryState, dispatchRetry] = useReducer(retryReducer, initialRetryState);
  const { attempt } = retryState;
  const [notice, setNotice] = useState<Notice | null>(null);
  const [credential, setCredential] = useState<OneTimeCredential | null>(null);

  // 读取和写入依赖最新快照，但 module 只装配一次。
  const dataRef = useRef(data);
  dataRef.current = data;
  const originsRef = useRef(origins);
  originsRef.current = origins;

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
      setData(emptyData(readConnection().tenant));
      setOrigins(emptyOrigins());
      clearCollectionLoading();
      setErrors({});
      dispatchRetry({ kind: "load" });
      return;
    }
    // 重试计划只在 attempt / connected 变化时消费一次；清空目标不会重跑本 effect。
    const plan = loadPlan(retryState);
    dispatchRetry({ kind: "load" });
    beginCollectionLoading(plan);
    setErrors((current) => {
      const next = { ...current };
      for (const collection of plan) delete next[collection];
      return next;
    });
    void consoleRead.load({
      plan,
      snapshot: dataRef.current,
      origins: originsRef.current,
      tenantKey: readConnection().tenant,
    })
      .then((result) => {
        if (cancelled) return;
        setData((current) => ({ ...current, ...result.data }));
        setOrigins(result.origins);
        setErrors((current) => ({ ...current, ...result.errors }));
      })
      .catch((reason) => {
        if (!cancelled) setErrors((current) => ({ ...current, audit: toConsoleError(reason, "CONSOLE_LOAD_FAILED") }));
      })
      .finally(() => { endCollectionLoading(plan); });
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

  // 深模块装配：HttpWritePort 是唯一执行入口；登录状态由 api seam 回答。
  const write = useMemo(
    () => createAdminWriteModule({
      isConnected,
      effects: createConsoleEffects(() => dispatchRetry({ kind: "invalidate" }), setNotice, setCredential),
      http: createHttpWritePort(api, (code) => {
        // live 模式 permissions 已加载为后端实体（id 为 UUID、code 为业务码）；
        // 把 UI 勾选的 code 解析成 id 提交。映射为空则原样透传。
        const match = dataRef.current.permissions.find((p) => p.code === code || p.id === code);
        return match?.id;
      }),
    }),
    [dispatchRetry],
  );

  const connect = useCallback(async () => {
    // 登录完全委托 pages-web：连接配置来自部署配置，页面不保存任何连接信息。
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

  const value = useMemo<ConsoleContextValue>(() => ({
    data, origins, page, setPage, scope, setScope,
    theme: resolved, themeMode, setThemeMode,
    connected, connection, connect, disconnect,
    errors, retryCollections: (collections) => dispatchRetry({ kind: "retry", collections }),
    notice, notify, dismissNotice: () => setNotice(null),
    credential, closeCredential,
    ...createAdminActions({ write, data }),
  }), [data, origins, page, scope, resolved, themeMode, connected, connection, connect, disconnect, errors, dispatchRetry, notice, notify, credential, closeCredential, write]);

  return <ConsoleContext.Provider value={value}>{children}</ConsoleContext.Provider>;
}

export function useConsole(): ConsoleContextValue {
  const context = useContext(ConsoleContext);
  if (!context) throw new Error(t("error.useConsoleOutsideProvider"));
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
  const { errors, retryCollections } = useConsole();
  const loading = useCollectionLoading(collections);
  return {
    loading,
    errors: declaredErrors(errors, collections),
    retry: () => retryCollections(collections),
  };
}
