// 控制台读取的深模块：依赖排序、角色投影、部分失败、来源与重试计划都在这里。
// React 只把一次 load 的结果发布出去，不再自己拼 fetch / join / origins。

import type {
  Activity, AppItem, Branding, ConsoleData, DataOrigins, Org, OverviewMetrics, PendingItem, Permission, Provider, Role, RoleBinding, ScimToken, User, Webhook,
} from "./data.ts";
import { emptyData, emptyOrigins } from "./data.ts";
import { toConsoleError } from "./console-error.ts";
import { resolveLoadErrors, resolveOrigins, type LoadErrors, type LoadedCollection, type OriginLoadResults } from "./origins.ts";
import type { CollectionPage, CollectionQuery } from "./api.ts";
import { emptyPage } from "./page-read.ts";
import type { PageLoader } from "./page-read.ts";

/** One server-paginated read. It shares the module's lifetime and invalidation. */
export interface ConsolePageSnapshot<T> extends CollectionPage<T> {
  loading: boolean;
  error: string | null;
}

export interface ConsolePageHandle<T> {
  snapshot: () => ConsolePageSnapshot<T>;
  subscribe: (listener: () => void) => () => void;
  /**
   * 重读这一页。带上实现时替换本句柄的投影，后续失效扇出也用它：
   * 同一查询下参考数据变了，重读必须用新的投影，而不是句柄创建时的旧闭包。
   */
  reload: (load?: PageLoader<T>) => Promise<void>;
  close: () => void;
}

export interface ConsoleResourceSnapshot<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
}

export interface ConsoleResourceHandle<T> {
  snapshot(): ConsoleResourceSnapshot<T>;
  subscribe(listener: () => void): () => void;
  reload(load?: () => Promise<T | null>): Promise<void>;
  close(): void;
}

export interface ConsoleReadPort {
  loadOrgs(): Promise<Org[]>;
  loadUsers(): Promise<User[]>;
  loadPermissions(): Promise<Permission[]>;
  loadProviders(): Promise<Provider[]>;
  loadScimTokens(): Promise<ScimToken[]>;
  loadWebhooks(): Promise<Webhook[]>;
  loadApps(): Promise<AppItem[]>;
  loadBranding(): Promise<Branding>;
  loadOverview(): Promise<OverviewMetrics>;
  loadRecentActivity(): Promise<Activity[]>;
  loadPending(): Promise<PendingItem[]>;
  loadBindings(users: User[], orgs: Org[]): Promise<RoleBinding[]>;
  loadRoles(permissions: Permission[], bindings: RoleBinding[]): Promise<Role[]>;
}

interface ConsoleReadInput {
  /** 本次真正要覆盖的读取集合。 */
  plan: readonly LoadedCollection[];
  /** 只读快照：基础读取失败时不再作为角色 join 的输入。 */
  snapshot: ConsoleData;
  origins: DataOrigins;
  tenantKey: string;
}

interface ConsoleReadResult {
  /** 只包含本次成功取回的字段；未覆盖的集合保留上一次数据。 */
  data: Partial<ConsoleData>;
  origins: DataOrigins;
  errors: LoadErrors;
}

const BASE_COLLECTIONS: readonly LoadedCollection[] = [
  "orgs", "users", "permissions", "providers", "scimTokens", "webhooks", "apps", "branding", "audit", "activities", "pending",
];

const ROLE_DEPENDENCIES: readonly LoadedCollection[] = ["users", "orgs", "permissions"];

type Settled = PromiseSettledResult<unknown>;

function readBase(port: ConsoleReadPort, collection: LoadedCollection): Promise<unknown> {
  switch (collection) {
    case "orgs": return port.loadOrgs();
    case "users": return port.loadUsers();
    case "permissions": return port.loadPermissions();
    case "providers": return port.loadProviders();
    case "scimTokens": return port.loadScimTokens();
    case "webhooks": return port.loadWebhooks();
    case "apps": return port.loadApps();
    case "branding": return port.loadBranding();
    case "audit": return port.loadOverview();
    case "activities": return port.loadRecentActivity();
    case "pending": return port.loadPending();
    default: throw new Error(`console-read: unsupported base collection ${collection}`);
  }
}

async function read(port: ConsoleReadPort, input: ConsoleReadInput, current: () => boolean): Promise<ConsoleReadResult> {
  const base = BASE_COLLECTIONS.filter((collection) => input.plan.includes(collection));
  const settled = await Promise.allSettled(base.map((collection) => Promise.resolve().then(() => readBase(port, collection))));
  if (!current()) throw new Error("read cancelled");
  const by: Partial<Record<LoadedCollection, Settled>> = {};
  const loads: OriginLoadResults = {};
  base.forEach((collection, index) => {
    by[collection] = settled[index] as Settled;
    (loads as Record<string, unknown>)[collection] = settled[index];
  });

  const data: Partial<ConsoleData> = {};
  if (by.orgs?.status === "fulfilled") data.orgs = by.orgs.value as Org[];
  if (by.users?.status === "fulfilled") data.users = by.users.value as User[];
  if (by.permissions?.status === "fulfilled") data.permissions = by.permissions.value as Permission[];
  if (by.providers?.status === "fulfilled") data.providers = by.providers.value as Provider[];
  if (by.scimTokens?.status === "fulfilled") data.scimTokens = by.scimTokens.value as ScimToken[];
  if (by.webhooks?.status === "fulfilled") data.webhooks = by.webhooks.value as Webhook[];
  if (by.apps?.status === "fulfilled") data.apps = by.apps.value as AppItem[];
  if (by.branding?.status === "fulfilled") data.branding = by.branding.value as Branding;
  // 最近活动是审计端点的最新若干行，与 overview 摘要是两条独立事实：
  // 摘要成功不代表活动可读，反之亦然，各自按自己的结算结果发布。
  if (by.activities?.status === "fulfilled") data.activities = by.activities.value as Activity[];
  if (by.pending?.status === "fulfilled") data.pending = by.pending.value as PendingItem[];
  data.tenant = { ...input.snapshot.tenant, key: input.tenantKey };
  if (by.audit?.status === "fulfilled") {
    // overview 是聚合摘要，不是事件列表：事件明细由审计页自己读端点，
    // 读取模块不在这里拼一张「摘要派生的事件表」，也不用趋势伪造主体 / 类型 / IP。
    data.overview = by.audit.value as OverviewMetrics;
    data.audit = [];
  }

  if (input.plan.includes("roles")) {
    const failedDependency = ROLE_DEPENDENCIES.find((collection) => by[collection]?.status === "rejected");
    if (failedDependency) {
      // 依赖读取失败时保留旧数据，但不能把旧数据当成新的角色快照；
      // 错误归属 roles，定向重试只重取 roles 及其依赖。
      loads.roles = { status: "rejected", reason: (by[failedDependency] as PromiseRejectedResult).reason };
    } else {
      const valueOf = <T,>(collection: LoadedCollection, fallback: T): T => {
        const result = by[collection];
        return result?.status === "fulfilled" ? (result.value as T) : fallback;
      };
      try {
        const users = valueOf("users", input.snapshot.users);
        const orgs = valueOf("orgs", input.snapshot.orgs);
        const permissions = valueOf("permissions", input.snapshot.permissions);
        const bindings = await port.loadBindings(users, orgs);
        if (!current()) throw new Error("read cancelled");
        const roles = await port.loadRoles(permissions, bindings);
        loads.roles = { status: "fulfilled", value: roles };
        data.roles = roles;
      } catch (reason) {
        // 角色权限读取失败到此才可见：不再被 adapter 吞成空权限列表。
        loads.roles = { status: "rejected", reason };
      }
    }
  }

  return { data, origins: resolveOrigins(input.origins, loads), errors: resolveLoadErrors(loads) };
}

export interface ConsoleReadSnapshot {
  data: ConsoleData;
  origins: DataOrigins;
  errors: LoadErrors;
  loading: readonly LoadedCollection[];
}

const READ_COLLECTIONS = [...BASE_COLLECTIONS, "roles"] as const;
type LoadingLease = (collections: readonly LoadedCollection[]) => () => void;

// One observable lifetime owns publication, retries and cancellation. React and
// tests use this same interface; draft collections retain their own lifetimes.
export function createConsoleReadModule(port: ConsoleReadPort, acquireLoading: LoadingLease = () => () => {}) {
  let tenantKey = "";
  let connected = false;
  let generation = 0;
  let active: { plan: readonly LoadedCollection[]; release: () => void } | null = null;
  let state: ConsoleReadSnapshot = { data: emptyData(tenantKey), origins: emptyOrigins(), errors: {}, loading: [] };
  const listeners = new Set<() => void>();
  const publish = (next: ConsoleReadSnapshot) => {
    state = next;
    for (const listener of listeners) listener();
  };
  const cancel = () => {
    generation++;
    active?.release();
    active = null;
  };
  // Every subscribed list or sub-resource shares cancellation and invalidation.
  const resources = new Set<{ collections: readonly LoadedCollection[]; reload: () => Promise<void>; cancel: () => void }>();
  const leases = new Map<symbol, readonly LoadedCollection[]>();
  const loadingChanged = () => publish({ ...state, loading: [...new Set([...leases.values()].flat())] });
  const acquire = (collections: readonly LoadedCollection[]) => {
    const token = Symbol();
    leases.set(token, collections);
    const releaseExternal = acquireLoading(collections);
    loadingChanged();
    return () => {
      if (!leases.delete(token)) return;
      releaseExternal();
      loadingChanged();
    };
  };
  const resource = <T,>(load: () => Promise<T | null>, collections: readonly LoadedCollection[] = []): ConsoleResourceHandle<T> => {
    let projection = load;
    let snapshot: ConsoleResourceSnapshot<T> = { data: null, loading: false, error: null };
    let run = 0;
    let active = false;
    let release: (() => void) | null = null;
    const observers = new Set<() => void>();
    const publish = (next: ConsoleResourceSnapshot<T>) => {
      snapshot = next;
      for (const listener of observers) listener();
    };
    const cancel = () => { run++; release?.(); release = null; };
    const readOnce = async () => {
      cancel();
      const mine = run;
      release = acquire(collections);
      publish({ ...snapshot, loading: true, error: null });
      try {
        const data = await projection();
        if (mine !== run) return;
        publish({ data, loading: false, error: null });
      } catch (reason) {
        if (mine !== run) return;
        publish({ ...snapshot, loading: false, error: toConsoleError(reason, "COLLECTION_PAGE.LOAD_FAILED").message });
      } finally {
        if (mine === run) { release?.(); release = null; }
      }
    };
    const entry = { collections, reload: readOnce, cancel: () => { cancel(); publish({ data: null, loading: false, error: null }); } };
    const close = () => {
      if (!active) return;
      active = false;
      resources.delete(entry);
      entry.cancel();
    };
    return {
      snapshot: () => snapshot,
      subscribe(listener) {
        observers.add(listener);
        if (!active) { active = true; resources.add(entry); void readOnce(); }
        return () => { observers.delete(listener); if (!observers.size) close(); };
      },
      reload(next) { if (next) projection = next; return active ? readOnce() : Promise.resolve(); },
      close() { close(); observers.clear(); },
    };
  };
  const page = <T,>(load: PageLoader<T>, query: CollectionQuery, collection?: LoadedCollection): ConsolePageHandle<T> => {
    let projection = load;
    const actualQuery = { ...query, limit: query.limit ?? 50 };
    const handle = resource(() => projection(actualQuery), collection ? [collection] : []);
    let previous: ConsoleResourceSnapshot<CollectionPage<T>> | null = null;
    let snapshot: ConsolePageSnapshot<T>;
    return {
      snapshot() {
        const next = handle.snapshot();
        if (next !== previous) {
          previous = next;
          snapshot = { ...(next.data ?? emptyPage<T>(actualQuery)), loading: next.loading, error: next.error };
        }
        return snapshot;
      },
      subscribe: handle.subscribe,
      reload(next) { if (next) projection = next; return handle.reload(); },
      close: handle.close,
    };
  };
  let brandingRead: Promise<Branding> | null = null;
  let brandingValue: Branding | null = null;
  let brandingEpoch = 0;
  let brandingRevision = 0;
  const applyBranding = (branding: Branding) => {
    brandingRevision++;
    brandingValue = branding;
    const errors = { ...state.errors }; delete errors.branding;
    publish({ ...state, data: { ...state.data, branding }, origins: { ...state.origins, branding: "live" }, errors });
  };
  const readBranding = (refresh = false): Promise<Branding> => {
    if (!refresh && brandingValue) return Promise.resolve(brandingValue);
    if (!refresh && state.origins.branding === "live" && !state.errors.branding) return Promise.resolve(state.data.branding);
    if (!brandingRead) {
      const epoch = brandingEpoch, revision = brandingRevision;
      const pending = port.loadBranding().then((branding) => {
        if (epoch === brandingEpoch && revision === brandingRevision) {
          brandingValue = branding;
          if (connected) applyBranding(branding);
        }
        return branding;
      });
      brandingRead = pending;
      void pending.finally(() => { if (brandingRead === pending) brandingRead = null; }).catch(() => {});
    }
    return brandingRead;
  };
  const readPort = { ...port, loadBranding: readBranding };
  const start = async (requested: readonly LoadedCollection[]): Promise<void> => {
    if (!connected) return;
    // Superseding a load carries its unfinished collections into the new plan.
    // A targeted retry cannot discard an unrelated in-flight refresh.
    const targets = new Set([...requested, ...(active?.plan ?? [])]);
    if (targets.has("roles")) {
      for (const dependency of ROLE_DEPENDENCIES) {
        if (state.origins[dependency] !== "live" || state.errors[dependency]) targets.add(dependency);
      }
    }
    const plan = READ_COLLECTIONS.filter((collection) => targets.has(collection));
    if (!plan.length) return;
    cancel();
    const run = generation;
    const brandRevision = brandingRevision;
    const errors = { ...state.errors };
    for (const collection of plan) delete errors[collection];
    const release = acquire(plan);
    active = { plan, release };
    publish({ ...state, errors });
    try {
      const result = await read(readPort, { plan, snapshot: state.data, origins: state.origins, tenantKey }, () => run === generation && connected);
      if (run !== generation || !connected) return;
      if (brandRevision !== brandingRevision) {
        delete result.data.branding;
        result.origins.branding = state.origins.branding;
        delete result.errors.branding;
      }
      active = null;
      release();
      publish({ data: { ...state.data, ...result.data }, origins: result.origins, errors: { ...state.errors, ...result.errors }, loading: state.loading });
    } catch (reason) {
      if (run !== generation || !connected) return;
      active = null;
      const errors = { ...state.errors };
      for (const collection of plan) errors[collection] = toConsoleError(reason, "CONSOLE_LOAD_FAILED");
      publish({ ...state, errors });
      release();
    }
  };
  return {
    snapshot: () => state,
    subscribe(listener: () => void) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    connect(key: string): Promise<void> {
      cancel();
      if (tenantKey && tenantKey !== key) { brandingEpoch++; brandingRead = null; brandingValue = null; }
      tenantKey = key;
      connected = true;
      publish({ data: emptyData(key), origins: emptyOrigins(), errors: {}, loading: [] });
      for (const entry of resources) void entry.reload();
      return start(READ_COLLECTIONS);
    },
    disconnect() {
      connected = false;
      cancel();
      brandingEpoch++; brandingRead = null; brandingValue = null;
      for (const entry of resources) entry.cancel();
      publish({ data: emptyData(tenantKey), origins: emptyOrigins(), errors: {}, loading: [] });
    },
    retry(collections: readonly LoadedCollection[]) { return this.invalidate(collections); },
    invalidate(collections?: readonly LoadedCollection[], echoed?: unknown) {
      if (collections?.length === 1 && collections[0] === "branding" && echoed !== undefined) {
        if (connected) applyBranding(echoed as Branding);
        return Promise.resolve();
      }
      const requested = collections
        ? READ_COLLECTIONS.filter((collection) => collections.includes(collection))
        : READ_COLLECTIONS;
      const scope = collections ? new Set(collections) : null;
      if (!scope || scope.has("branding")) {
        brandingValue = null;
        publish({ ...state, origins: { ...state.origins, branding: "unavailable" } });
      }
      const refreshes = [...resources].filter((entry) => !scope || !entry.collections.length || entry.collections.some((collection) => scope.has(collection))).map((entry) => entry.reload());
      return Promise.all([start(requested), ...refreshes]).then(() => {});
    },
    page,
    resource,
    readBranding,

  };
}
