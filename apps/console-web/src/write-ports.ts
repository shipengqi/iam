// C5 内部 port 与共享类型。写意图清单来自生成的跨语言契约，不在此重复声明。
//
// 一个写意图 = 一份纯数据 spec + HttpWritePort adapter：
//   - HttpWritePort：调用 admin API，服务端拥有领域规则
// module 只持有 spec（intent、参数、refresh、localOnly），不感知任一 adapter 的实现细节。

import { INTENTS } from "./admin-contract.generated.ts";
import type {
  AccountStatus, ClientStatus, WebhookStatus,
} from "./status.ts";
import type {
  ABACPolicyInput, AppBrandingOverlay, AppItem, AppPolicyPatch, Branding, Permission, Provider, RoleBinding, UserProfilePatch, Webhook,
} from "./data.ts";
import type { RoleScope } from "./scope.ts";
import type { TenantConfig } from "./tenant-config.ts";
import type { OrgMFAPolicy } from "./api.ts";
import type { LoadedCollection } from "./origins.ts";

export type NoticeTone = "info" | "success" | "error";

export interface Notice {
  text: string;
  tone: NoticeTone;
  code: string;
}

export interface OneTimeCredential {
  label: string;
  value: string;
  hint: string;
}

/** 每个写意图的参数形状。是 WriteSpec 判别式窄化的依据。 */
export interface WriteParams {
  ORG_CREATE: { name: string; code: string; parentId?: string };
  ORG_MFA_SAVE: { id: string; policy: OrgMFAPolicy };
  ORG_DELETE: { id: string };
  USER_CREATE: { name: string; username: string; password: string; email: string; orgIds: string[] };
  USER_UPDATE: { id: string; patch: UserProfilePatch };
  USER_PHONE_UPDATE: { id: string; phone: string };
  USER_EMAIL_UPDATE: { id: string; email: string };
  USER_STATUS: { id: string; status: AccountStatus };
  USER_DELETE: { id: string };
  USER_PASSWORD_RESET: { id: string; newPassword: string };
  USER_FORCE_LOGOUT: { id: string };
  USER_UNLOCK: { id: string };
  USER_EMAIL_RESEND: { id: string };
  USER_EMAIL_VERIFY: { id: string; email: string };
  USER_ORGS_UPDATE: { id: string; orgIds: string[] };
  ROLE_CREATE: { name: string; scope: RoleScope };
  /** code/parentId 必须原样回传：后端 UpdateRole 覆盖这两个字段且禁止变更作用域。 */
  ROLE_UPDATE: { id: string; code: string; name: string; description: string; parentId: string; scope: RoleScope };
  /** 目标集合：current 是写入前权威基准，permissions 是期望集合。 */
  ROLE_PERMISSIONS_SET: { id: string; current: string[]; permissions: string[] };
  // 绑定的组织身份只有 binding.org 一处；租户级为 null。
  ROLE_BINDING_ADD: { roleId: string; binding: Omit<RoleBinding, "id" | "createdAt"> };
  ROLE_BINDING_REMOVE: { roleId: string; bindingId: string };
  ROLE_EXCLUSION_CREATE: { roleAId: string; roleBId: string };
  ROLE_EXCLUSION_DELETE: { id: string };
  GROUP_BINDING_ADD: { groupId: string; roleId: string };
  GROUP_BINDING_REMOVE: { id: string };
  ROLE_DATA_SCOPE: { roleId: string; scope: string };
  PERMISSION_CREATE: { input: Omit<Permission, "id" | "roleCount"> };
  PERMISSION_DELETE: { id: string };
  IDP_CREATE: Pick<Provider, "key" | "name" | "type" | "callback"> & { config?: Record<string, unknown> };
  IDP_SAVE: { key: string; patch: Partial<Provider> & { config?: Record<string, unknown> } };
  IDP_DELETE: { key: string };
  IDP_TEST: { key: string };
  IDENTITY_MAPPING_PREBIND: { userId: string; providerKey: string; subject: string; email?: string; emailVerified?: boolean };
  SCIM_TOKEN_CREATE: { name: string };
  SCIM_TOKEN_REVOKE: { id: string };
  WEBHOOK_CREATE: Omit<Webhook, "id">;
  WEBHOOK_TOGGLE: { id: string; status?: WebhookStatus };
  WEBHOOK_DELETE: { id: string };
  WEBHOOK_TEST: { id: string };
  APP_CREATE: Omit<AppItem, "id">;
  APP_TOGGLE: { id: string; status?: ClientStatus; patch?: AppPolicyPatch };
  APP_DELETE: { id: string };
  BRANDING_SAVE: { config: Branding };
  APP_BRANDING_SAVE: { id: string; overlay: AppBrandingOverlay };
  APP_BRANDING_PUBLISH: { id: string };
  BRANDING_PUBLISH: Record<string, never>;
  POLICY_SAVE: { config: TenantConfig };
  ABAC_CREATE: { input: ABACPolicyInput };
  ABAC_SAVE: { id: string; input: ABACPolicyInput };
  ABAC_DELETE: { id: string };
}

/** 写意图集合由生成的 INTENTS 唯一拥有；WriteParams 只补充参数形状。 */
export type WriteIntent = keyof typeof INTENTS;

export type LocalOnlyIntent = {
  [K in WriteIntent]: (typeof INTENTS)[K]["localOnly"] extends true ? K : never;
}[WriteIntent];

export type LiveIntent = Exclude<WriteIntent, LocalOnlyIntent>;

interface WriteSpecBase<K extends WriteIntent> {
  intent: K;
  label: string;
  params: WriteParams[K];
  /** 成功后是否让服务端数据重新加载；只对 live 生效。 */
  refresh: "server" | "none";
  /** true 表示后端没有该端点——操作将被拒绝。 */
  localOnly: boolean;
  /** 覆盖未实现功能的默认文案。 */
  gapMessage?: string;
  /** 仅 live 返回值可能含一次性明文；未实现功能绝不调用。 */
  onCredential?: (value: unknown) => OneTimeCredential | null;
}

/** 声明式写意图：只有 intent / 参数 / refresh / localOnly，不含任何执行路径。 */
export type WriteSpec = { [K in WriteIntent]: WriteSpecBase<K> }[WriteIntent];

/** 由生成契约派生的意图子集；HTTP adapter 只实现 LiveIntent。 */
export type LiveWriteSpec = Extract<WriteSpec, { intent: LiveIntent }>;

export type WriteResult =
  | { ok: true; code: string; message: string; value: unknown; credential: OneTimeCredential | null }
  | { ok: false; code: string; message: string; value: null; credential: null };

/** 内部 port：副作用。生产 adapter = ConsoleEffects；测试 adapter = MemoryEffects。 */
export interface WriteEffects {
  notify(n: Notice): void;
  /** 只失效受本次写意图影响的集合；省略时保持全量失效的兼容行为。 */
  invalidate(collections?: readonly LoadedCollection[]): void;
  revealCredential(c: OneTimeCredential): void;
}

/** 唯一执行 port：调用 admin API。服务端是领域规则的唯一持有者。 */
export interface HttpWritePort {
  perform(spec: WriteSpec): Promise<unknown>;
}

/** 唯一外部 seam。页面与 store 只依赖 execute(spec)。 */
export interface AdminWriteModule {
  execute(spec: WriteSpec): Promise<WriteResult>;
}
