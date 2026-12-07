// 控制台读取的深模块：依赖排序、角色投影、部分失败、来源与重试计划都在这里。
// React 只把一次 load 的结果发布出去，不再自己拼 fetch / join / origins。

import type {
  AppItem, Branding, ConsoleData, DataOrigins, Org, OverviewMetrics, Permission, Provider, Role, RoleBinding, ScimToken, User, Webhook,
} from "./data.ts";
import { resolveLoadErrors, resolveOrigins, type LoadErrors, type LoadedCollection, type OriginLoadResults } from "./origins.ts";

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
  loadBindings(users: User[], orgs: Org[]): Promise<RoleBinding[]>;
  loadRoles(permissions: Permission[], bindings: RoleBinding[]): Promise<Role[]>;
}

export interface ConsoleReadInput {
  /** 本次真正要覆盖的集合；空计划由 collections.loadPlan 归一为全量。 */
  plan: readonly LoadedCollection[];
  /** 只读快照：基础读取失败时不再作为角色 join 的输入。 */
  snapshot: ConsoleData;
  origins: DataOrigins;
  tenantKey: string;
}

export interface ConsoleReadResult {
  /** 只包含本次成功取回的字段；未覆盖的集合保留上一次数据。 */
  data: Partial<ConsoleData>;
  origins: DataOrigins;
  errors: LoadErrors;
}

const BASE_COLLECTIONS: readonly LoadedCollection[] = [
  "orgs", "users", "permissions", "providers", "scimTokens", "webhooks", "apps", "branding", "audit",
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
    default: throw new Error(`console-read: unsupported base collection ${collection}`);
  }
}

// createConsoleReadModule 拥有一个完整的加载生命周期。两个 adapter（HTTP /
// 确定性内存）在同一 seam 上执行，调度与失败语义不随 adapter 改变。
export function createConsoleReadModule(port: ConsoleReadPort) {
  return {
    async load(input: ConsoleReadInput): Promise<ConsoleReadResult> {
      const base = BASE_COLLECTIONS.filter((collection) => input.plan.includes(collection));
      const settled = await Promise.allSettled(base.map((collection) => readBase(port, collection)));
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
      data.tenant = { ...input.snapshot.tenant, key: input.tenantKey };
      if (by.audit?.status === "fulfilled") {
        // overview 是聚合摘要，不是事件列表；后端尚无真实审计事件端点，
        // 所以显式清空事件集合，绝不用趋势伪造主体 / 类型 / IP。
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
    },
  };
}
