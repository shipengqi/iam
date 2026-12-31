import { t } from "./i18n/index.ts";
// 控制台全局状态：仅消费真实 admin API 数据。
// 所有写意图收进单一 write-registry.ts；执行由 AdminWriteModule 经单一 HttpTransport seam 完成。
// 本文件只做装配，并如实记录每个集合的数据来源（live / unavailable）。

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import type { ReactNode } from "react";
import {
  applyTheme, createThemeStorage, resolveTheme, watchSystemTheme,
  type ResolvedTheme, type ThemeMode,
} from "@iam/ui";
import { api, isConnected, readConnection, request } from "./api.ts";
import type { Connection } from "./api.ts";
import { login as oidcLogin, logout as oidcLogout } from "./oidc.ts";
import type { Branding, ConsoleData, DataOrigins, PageKey, RoleBinding } from "./data.ts";
import { createHttpWritePort } from "./write-registry.ts";
import { createAdminWriteModule } from "./write-transaction.ts";
import type { AdminWriteModule, Notice, OneTimeCredential } from "./write-ports.ts";
import type { LoadedCollection, LoadErrors } from "./origins.ts";
import { createConsoleReadModule, type ConsolePageHandle, type ConsolePageSnapshot, type ConsoleResourceHandle, type ConsoleResourceSnapshot } from "./console-read.ts";
import type { CollectionPage, CollectionQuery } from "./api.ts";
import { pageQueryKey, sameReferences } from "./page-read.ts";
import { toConsoleError } from "./console-error.ts";
import { createOrgDirectory, type OrgDirectory } from "./org-directory.ts";
import {
  declaredErrors, type CollectionErrors,
} from "./collections.ts";
const themeStore = createThemeStorage("iam_console_theme");


export interface ConsoleContextValue {
  data: ConsoleData;
  loading: readonly LoadedCollection[];
  /** 每个集合的数据来源：页面按此渲染「暂无数据」标识，而不是用 connected 冒充真实。 */
  origins: DataOrigins;
  page: PageKey;
  setPage: (page: PageKey) => void;
  scope: string | null;
  setScope: (scope: string | null) => void;
  connected: boolean;
  connection: Connection;
  /** 触发 OIDC 登录（跳托管登录页）；成功后回调换 token 并刷新状态。 */
  connect: () => Promise<void>;
  /** OIDC 登出：清本地 token + 跳 end_session 撤销服务端凭据。 */
  disconnect: () => void;
  errors: LoadErrors;
  /** 一次重试覆盖声明的全部集合；其它集合的错误与数据不受影响。 */
  retryCollections: (collections: readonly LoadedCollection[]) => void;
  /** 分页读取与全局快照共用同一个生命周期与失效规则。 */
  readPage: <T,>(load: (query: CollectionQuery) => Promise<CollectionPage<T>>, query: CollectionQuery, collection?: LoadedCollection) => ConsolePageHandle<T>;
  readResource: <T,>(load: () => Promise<T | null>, collections?: readonly LoadedCollection[]) => ConsoleResourceHandle<T>;
  readBranding: (refresh?: boolean) => Promise<Branding>;
  /** 唯一写 seam：所有控制台写操作都按声明的 WriteIntent 经过此入口。 */
  write: AdminWriteModule["write"];
  /** 角色投影使用的权威绑定，来自读取模块的已加载角色快照。 */
  roleBindings: RoleBinding[];
  notify: (text: string, tone?: Notice["tone"]) => void;
}

export interface ConsoleUIValue {
  theme: ResolvedTheme;
  themeMode: ThemeMode;
  setThemeMode: (mode: ThemeMode) => void;
  notice: Notice | null;
  dismissNotice: () => void;
  credential: OneTimeCredential | null;
  closeCredential: () => void;
}

type ConsoleDataValue = Pick<ConsoleContextValue, "data" | "loading" | "origins" | "errors" | "roleBindings" | "page" | "setPage" | "scope" | "setScope" | "connected" | "connection">;
type ConsoleActionsValue = Omit<ConsoleContextValue, keyof ConsoleDataValue>;
const ConsoleDataContext = createContext<ConsoleDataValue | null>(null);
const ConsoleActionsContext = createContext<ConsoleActionsValue | null>(null);
const ConsoleUIContext = createContext<ConsoleUIValue | null>(null);

function errorMessage(error: unknown): string {
  return toConsoleError(error).message;
}

export function ConsoleProvider({ children }: { children: ReactNode }) {
  const consoleRead = useMemo(() => createConsoleReadModule(api), []);
  const { data, origins, errors, loading } = useSyncExternalStore(consoleRead.subscribe, consoleRead.snapshot, consoleRead.snapshot);
  const [page, setPage] = useState<PageKey>("overview");
  const [scope, setScope] = useState<string | null>(null);
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => themeStore.read());
  const [resolved, setResolved] = useState<ResolvedTheme>(() => resolveTheme(themeStore.read()));
  const [connected] = useState(isConnected);
  const [connection] = useState<Connection>(readConnection);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [credential, setCredential] = useState<OneTimeCredential | null>(null);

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
    if (connected) void consoleRead.connect(connection.tenant);
    return () => consoleRead.disconnect();
  }, [consoleRead, connected, connection.tenant]);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 4200);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const notify = useCallback((text: string, tone: Notice["tone"] = "info") => {
    setNotice({ text, tone, code: "CONSOLE_NOTICE" });
  }, []);
  const closeCredential = useCallback(() => setCredential(null), []);
  // 投影使用的权威绑定：只随角色快照变化，不随页面切换 / 提示条抖动，
  // 否则分页读取的参考关系每次 render 都是新数组，会反复重读。
  const roleBindings = useMemo(() => data.roles.flatMap((role) => role.bindings), [data.roles]);

  // 深模块装配：HttpWritePort 直接绑定唯一 request 传输 seam；登录状态由 api seam 回答。
  const write = useMemo(
    () => createAdminWriteModule({
      isConnected,
      effects: {
        notify: setNotice,
        invalidate: (collections, value) => { void consoleRead.invalidate(collections, value); },
        revealCredential: setCredential,
      },
      http: createHttpWritePort(request),
    }),
    [consoleRead],
  );

  const connect = useCallback(async () => {
    // 登录完全委托 pages-web：连接配置来自部署配置，页面不保存任何连接信息。
    try {
      const result = await oidcLogin();
      if (!result.ok) notify(t("error.loginRedirectFailed"), "error");
    } catch (err) {
      notify(`登录跳转失败：${errorMessage(err)}`, "error");
    }
  }, [notify]);

  const disconnect = useCallback(() => {
    // OIDC 登出：清本地会话 + 请求服务端撤销凭据，随后回到 console 登录入口。
    consoleRead.disconnect();
    void oidcLogout();
  }, [consoleRead]);

  const actions = useMemo<ConsoleActionsValue>(() => ({
    connect, disconnect, notify,
    retryCollections: (collections) => { void consoleRead.retry(collections); },
    readPage: consoleRead.page,
    readResource: consoleRead.resource,
    readBranding: consoleRead.readBranding,
    write: write.write,
  }), [connect, disconnect, notify, consoleRead, write]);
  const value = useMemo<ConsoleDataValue>(() => ({
    data, loading, origins, page, setPage, scope, setScope,
    connected, connection, errors, roleBindings,
  }), [data, loading, origins, page, scope, connected, connection, errors, roleBindings]);
  const dismissNotice = useCallback(() => setNotice(null), []);
  const ui = useMemo<ConsoleUIValue>(() => ({
    theme: resolved, themeMode, setThemeMode, notice, dismissNotice,
    credential, closeCredential,
  }), [resolved, themeMode, notice, dismissNotice, credential, closeCredential]);

  return (
    <ConsoleActionsContext.Provider value={actions}>
      <ConsoleDataContext.Provider value={value}>
        <ConsoleUIContext.Provider value={ui}>{children}</ConsoleUIContext.Provider>
      </ConsoleDataContext.Provider>
    </ConsoleActionsContext.Provider>
  );
}

export function useConsole(): ConsoleContextValue {
  const data = useContext(ConsoleDataContext);
  const actions = useConsoleActions();
  if (!data) throw new Error(t("error.useConsoleOutsideProvider"));
  return useMemo(() => ({ ...data, ...actions }), [data, actions]);
}

export function useConsoleActions(): ConsoleActionsValue {
  const actions = useContext(ConsoleActionsContext);
  if (!actions) throw new Error(t("error.useConsoleOutsideProvider"));
  return actions;
}

export function useConsoleUI(): ConsoleUIValue {
  const ui = useContext(ConsoleUIContext);
  if (!ui) throw new Error(t("error.useConsoleOutsideProvider"));
  return ui;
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
  const { errors, retryCollections, loading: pending } = useConsole();
  const loading = collections.some((collection) => pending.includes(collection));
  return {
    loading,
    errors: declaredErrors(errors, collections),
    retry: () => retryCollections(collections),
  };
}

/**
 * 服务端分页列表的 React seam。查询、加载、错误与取消都在 console-read 模块里，
 * 页面只持有查询条件；模块失效时所有在开的列表一起重读。
 *
 * 两条不变量由这里保证，页面不需要自己处理：
 * - 只有 `query` 决定「这是哪一页」。页面选择（当前角色等）必须进 query，
 *   否则切换选择不会换页。
 * - `load` 每次 render 都是最新的；参考数据（`references`）变化时用它重读，
 *   句柄与快照保留，列表不会闪成空白。
 */
export function useConsolePage<T>(
  load: (query: CollectionQuery) => Promise<CollectionPage<T>>,
  query: CollectionQuery,
  /** 这一页投影所依赖的参考数据（用户、组织、权限、绑定等）；变化即重读。 */
  references: readonly unknown[] = [],
  /** 这一页所属的读取集合；按意图失效时只有命中的页面才重读。 */
  collection?: LoadedCollection,
): ConsolePageSnapshot<T> & { reload: () => void } {
  const { readPage } = useConsole();
  const loadRef = useRef(load);
  loadRef.current = load;
  const key = pageQueryKey(query);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const handle = useMemo(() => readPage((next) => loadRef.current(next), query, collection), [readPage, key, collection]);
  // 生命周期归 handle 的订阅所有：退订即取消在途读取，重新订阅即重读。
  const snapshot = useSyncExternalStore(handle.subscribe, handle.snapshot, handle.snapshot);
  const previousReferences = useRef(references);
  useEffect(() => {
    if (sameReferences(previousReferences.current, references)) return;
    previousReferences.current = references;
    void handle.reload(loadRef.current);
  }, [handle, references]);
  return { ...snapshot, reload: handle.reload };
}

/** A selected entity or query owns one subscribed resource; writes invalidate its declared collections. */
export function useConsoleResource<T>(
  load: () => Promise<T | null>,
  identity: string | null,
  collections: readonly LoadedCollection[],
): ConsoleResourceSnapshot<T> & { reload: () => Promise<void> } {
  const { readResource } = useConsoleActions();
  const loadRef = useRef(load);
  loadRef.current = load;
  const key = collections.join("|");
  const handle = useMemo(() => readResource(() => loadRef.current(), collections), [readResource, identity, key]);
  const snapshot = useSyncExternalStore(handle.subscribe, handle.snapshot, handle.snapshot);
  return { ...snapshot, reload: handle.reload };
}
