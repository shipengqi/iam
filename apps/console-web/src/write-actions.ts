import { t } from "./i18n/index.ts";
// 管理端写 action 的声明层：每个 action 只产出一份纯数据 spec
// （intent / 参数 / refresh / localOnly），不内联任何 live / local 分支。
// 执行由 AdminWriteModule 调用 HttpWritePort 完成。

import { INTENTS } from "./admin-contract.generated.ts";
import type {
  ABACPolicyInput, AppBrandingOverlay, AppItem, AppPolicyPatch, Branding, ConsoleData, Permission, Provider, RoleBinding, Webhook,
} from "./data.ts";
import { nextStatus, type AccountStatus } from "./status.ts";
import type {
  AdminWriteModule, OneTimeCredential, WriteIntent, WriteParams, WriteResult, WriteSpec,
} from "./write-ports.ts";
import type { RoleScope } from "./scope.ts";
import type { TenantConfig } from "./tenant-config.ts";
import type { OrgMFAPolicy } from "./api.ts";

/** 所有写动作统一返回 Promise：页面可 await 结果，也可以忽略但由 pending 注册表提供 busy 态。 */
export interface AdminWriteActions {
  addOrg: (input: { name: string; code: string; parentId?: string }) => Promise<WriteResult>;
  saveOrgMfaPolicy: (id: string, policy: OrgMFAPolicy) => Promise<WriteResult>;
  removeOrg: (id: string) => Promise<WriteResult>;
  addUser: (input: { name: string; username: string; password: string; email: string; orgIds: string[] }) => Promise<WriteResult>;
  saveUserProfile: (id: string, patch: WriteParams["USER_UPDATE"]["patch"]) => Promise<WriteResult>;
  updateUserPhone: (id: string, phone: string) => Promise<WriteResult>;
  updateUserEmail: (id: string, email: string) => Promise<WriteResult>;
  /**
   * 切换账号状态。current 必须由调用方从它当前展示的那一行带入：
   * 用户列表按页读取，全局快照只保留前若干条，不能作为状态真值。
   */
  toggleUserStatus: (id: string, current: AccountStatus) => Promise<WriteResult>;
  removeUser: (id: string) => Promise<WriteResult>;
  resetPassword: (id: string) => Promise<WriteResult>;
  forceLogout: (id: string) => Promise<WriteResult>;
  unlockUser: (id: string) => Promise<WriteResult>;
  resendUserEmailVerification: (id: string) => Promise<WriteResult>;
  markUserEmailVerified: (id: string, email: string) => Promise<WriteResult>;
  assignUserOrgs: (id: string, orgIds: string[]) => Promise<WriteResult>;
  addRole: (name: string, scope: RoleScope) => Promise<WriteResult>;
  /** 编辑角色信息：code 与 parentId 由调用方从当前角色原样带入。 */
  updateRole: (input: WriteParams["ROLE_UPDATE"]) => Promise<WriteResult>;
  /** 一次提交目标权限集合；current 是调用方看到的权威基准，用于计算差集。 */
  setRolePermissions: (id: string, current: string[], permissions: string[]) => Promise<WriteResult>;
  addRoleBinding: (roleId: string, binding: Omit<RoleBinding, "id" | "createdAt">) => Promise<WriteResult>;
  removeRoleBinding: (roleId: string, bindingId: string) => Promise<WriteResult>;
  addRoleExclusion: (roleAId: string, roleBId: string) => Promise<WriteResult>;
  removeRoleExclusion: (id: string) => Promise<WriteResult>;
  addGroupBinding: (groupId: string, roleId: string) => Promise<WriteResult>;
  removeGroupBinding: (id: string) => Promise<WriteResult>;
  setRoleDataScope: (roleId: string, scope: string) => Promise<WriteResult>;
  addPermission: (input: Omit<Permission, "id" | "roleCount">) => Promise<WriteResult>;
  removePermission: (id: string) => Promise<WriteResult>;
  addProvider: (input: Pick<Provider, "key" | "name" | "type" | "callback">) => Promise<WriteResult>;
  saveProvider: (key: string, patch: Partial<Provider>) => Promise<WriteResult>;
  removeProvider: (key: string) => Promise<WriteResult>;
  testProvider: (key: string) => Promise<WriteResult>;
  prebindIdentity: (input: { userId: string; providerKey: string; subject: string; email?: string; emailVerified?: boolean }) => Promise<WriteResult>;
  addScimToken: (name: string) => Promise<WriteResult>;
  removeScimToken: (id: string) => Promise<WriteResult>;
  addWebhook: (input: Omit<Webhook, "id">) => Promise<WriteResult>;
  toggleWebhook: (id: string) => Promise<WriteResult>;
  removeWebhook: (id: string) => Promise<WriteResult>;
  testWebhook: (id: string) => Promise<WriteResult>;
  addApp: (input: Omit<AppItem, "id">) => Promise<WriteResult>;
  toggleApp: (id: string) => Promise<WriteResult>;
  saveApp: (id: string, patch: AppPolicyPatch) => Promise<WriteResult>;
  removeApp: (id: string) => Promise<WriteResult>;
  updateBranding: (config: Branding) => Promise<WriteResult>;
  saveAppBranding: (id: string, overlay: AppBrandingOverlay) => Promise<WriteResult>;
  publishAppBranding: (id: string) => Promise<WriteResult>;
  publishBranding: () => Promise<WriteResult>;
  savePolicies: (config: TenantConfig) => Promise<WriteResult>;
  createABAC: (input: ABACPolicyInput) => Promise<WriteResult>;
  saveABAC: (id: string, input: ABACPolicyInput) => Promise<WriteResult>;
  removeABAC: (id: string) => Promise<WriteResult>;
}

interface ActionMeta {
  label: string;
  /** true = 后端没有该端点；操作直接拒绝。 */
  localOnly: boolean;
  /** 仅 live 成功后的失效声明。 */
  refresh: "server" | "none";
}

type IntentMetaMap = { [K in WriteIntent]: ActionMeta };

/**
 * 每个写意图的 label / localOnly / refresh 由生成的跨语言 INTENTS 派生；
 * 这里只投影出 adapter 需要的字段，不再维护第二份枚举。
 */
export const ACTION_META: IntentMetaMap = Object.fromEntries(
  (Object.keys(INTENTS) as WriteIntent[]).map((intent) => [
    intent,
    {
      label: INTENTS[intent].label,
      localOnly: INTENTS[intent].localOnly,
      refresh: INTENTS[intent].refresh,
    },
  ]),
) as IntentMetaMap;

/**
 * 生成一次性重置密码：服务器密码策略要求大小写字母 + 数字 + 符号（至少 8 位）。
 * 用 Web Crypto 取值，保证每个类别至少出现一次后再洗牌，避免随机失败。
 */
export function generateResetPassword(): string {
  const classes = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%^&*"];
  const alphabet = classes.join("");
  // Rejection sampling avoids modulo bias; every draw uses fresh entropy.
  const randomIndex = (size: number): number => {
    const byte = new Uint8Array(1);
    const ceiling = 256 - 256 % size;
    do { globalThis.crypto.getRandomValues(byte); } while (byte[0] >= ceiling);
    return byte[0] % size;
  };
  const chars = classes.map((group) => group[randomIndex(group.length)]);
  while (chars.length < 16) chars.push(alphabet[randomIndex(alphabet.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join("");
}

export interface AdminActionDeps {
  write: AdminWriteModule;
  /**
   * 只读快照：仅用于把仍未分页的集合（Webhook、应用状态）折算成交付给 spec 的参数。
   * 分页集合（用户、权限）的当前状态必须由页面按行带入，不能回落到这里。
   */
  data: ConsoleData;
}

interface SpecOverrides {
  label?: string;
  gapMessage?: string;
  onCredential?: (value: unknown) => OneTimeCredential | null;
}

export function createAdminActions(deps: AdminActionDeps): AdminWriteActions {
  const { write } = deps;
  function runAsync<K extends WriteIntent>(
    intent: K,
    params: WriteParams[K],
    overrides: SpecOverrides = {},
  ): Promise<WriteResult> {
    const meta = ACTION_META[intent];
    const spec = {
      intent,
      label: overrides.label ?? meta.label,
      params,
      refresh: meta.refresh,
      localOnly: meta.localOnly,
      ...(overrides.gapMessage ? { gapMessage: overrides.gapMessage } : {}),
      ...(overrides.onCredential ? { onCredential: overrides.onCredential } : {}),
    } as WriteSpec;
    return write.execute(spec);
  }

  /** 与 runAsync 一样返回 Promise；页面可选择 await，忽略返回值也不会产生未处理拒绝。 */
  function run<K extends WriteIntent>(intent: K, params: WriteParams[K], overrides: SpecOverrides = {}): Promise<WriteResult> {
    return runAsync(intent, params, overrides);
  }

  return {
    addOrg: (input) => run("ORG_CREATE", input),
    saveOrgMfaPolicy: (id, policy) => runAsync("ORG_MFA_SAVE", { id, policy }),
    removeOrg: (id) => run("ORG_DELETE", { id }),
    addUser: (input) => run("USER_CREATE", input),
    saveUserProfile: (id, patch) => run("USER_UPDATE", { id, patch }),
    updateUserPhone: (id, phone) => run("USER_PHONE_UPDATE", { id, phone }),
    updateUserEmail: (id, email) => run("USER_EMAIL_UPDATE", { id, email }),
    toggleUserStatus: (id, current) => {
      const status = nextStatus(current);
      return run("USER_STATUS", { id, status }, { label: status === "active" ? t("users.enableAccount") : t("users.disableAccount") });
    },
    removeUser: (id) => run("USER_DELETE", { id }),
    resetPassword: (id) => {
      const newPassword = generateResetPassword();
      return run("USER_PASSWORD_RESET", { id, newPassword }, {
        // 只在 live 成功时由 write module 展示；未实现功能 绝不吐出明文。
        onCredential: () => ({
          label: t("users.resetPasswordLabel"),
          value: newPassword,
          hint: t("users.passwordHint"),
        }),
      });
    },
    forceLogout: (id) => run("USER_FORCE_LOGOUT", { id }),
    unlockUser: (id) => run("USER_UNLOCK", { id }, { label: t("users.unlock") }),
    resendUserEmailVerification: (id) => run("USER_EMAIL_RESEND", { id }, { label: t("users.resendVerification") }),
    markUserEmailVerified: (id, email) => run("USER_EMAIL_VERIFY", { id, email }, { label: t("users.markVerified") }),
    assignUserOrgs: (id, orgIds) => run("USER_ORGS_UPDATE", { id, orgIds }),
    addRole: (name, scope) => run("ROLE_CREATE", { name, scope }),
    updateRole: (input) => runAsync("ROLE_UPDATE", input),
    setRolePermissions: (id, current, permissions) => runAsync("ROLE_PERMISSIONS_SET", { id, current, permissions }),
    addRoleBinding: (roleId, binding) => run("ROLE_BINDING_ADD", { roleId, binding }),
    removeRoleBinding: (roleId, bindingId) => run("ROLE_BINDING_REMOVE", { roleId, bindingId }),
    addRoleExclusion: (roleAId, roleBId) => run("ROLE_EXCLUSION_CREATE", { roleAId, roleBId }),
    removeRoleExclusion: (id) => run("ROLE_EXCLUSION_DELETE", { id }),
    addGroupBinding: (groupId, roleId) => run("GROUP_BINDING_ADD", { groupId, roleId }),
    removeGroupBinding: (id) => run("GROUP_BINDING_REMOVE", { id }),
    setRoleDataScope: (roleId, scope) => run("ROLE_DATA_SCOPE", { roleId, scope }),
    addPermission: (input) => run("PERMISSION_CREATE", { input }),
    removePermission: (id) => run("PERMISSION_DELETE", { id }),
    addProvider: (input) => run("IDP_CREATE", input),
    saveProvider: (key, patch) => run("IDP_SAVE", { key, patch }),
    removeProvider: (key) => run("IDP_DELETE", { key }),
    testProvider: (key) => run("IDP_TEST", { key }, {
      // 本地适配器不会发起任何网络连接，文案不能声称已发送。
      gapMessage: t("write.connectionTestUnavailable"),
    }),
    prebindIdentity: (input) => run("IDENTITY_MAPPING_PREBIND", input),
    addScimToken: (name) => run("SCIM_TOKEN_CREATE", { name }, {
      // 未实现功能 不会调用此提取器；只有 live 返回值才可能含明文。
      onCredential: (value) => {
        if (!value || typeof value !== "object" || !("token" in value)) return null;
        const plain = (value as { token?: unknown }).token;
        if (typeof plain !== "string" || plain.length === 0) return null;
        return { label: "SCIM Token", value: plain, hint: t("integrations.onlyOnceCopy") };
      },
    }),
    removeScimToken: (id) => run("SCIM_TOKEN_REVOKE", { id }),
    addWebhook: (input) => run("WEBHOOK_CREATE", input),
    toggleWebhook: (id) => {
      const hook = deps.data.webhooks.find((item) => item.id === id);
      const status = nextStatus(hook?.status ?? "disabled");
      return run("WEBHOOK_TOGGLE", { id, status });
    },
    removeWebhook: (id) => run("WEBHOOK_DELETE", { id }),
    testWebhook: (id) => run("WEBHOOK_TEST", { id }),
    addApp: (input) => run("APP_CREATE", input, {
      // confidential 客户端 secret 只在创建响应里出现一次；未实现功能 不展示。
      onCredential: (value) => {
        if (!value || typeof value !== "object" || !("client_secret" in value)) return null;
        const plain = (value as { client_secret?: unknown }).client_secret;
        if (typeof plain !== "string" || !plain) return null;
        return { label: t("apps.clientSecret"), value: plain, hint: t("apps.secretHint") };
      },
    }),
    toggleApp: (id) => {
      const app = deps.data.apps.find((item) => item.id === id);
      const status = nextStatus(app?.status ?? "disabled");
      return run("APP_TOGGLE", { id, status });
    },
    saveApp: (id, patch) => runAsync("APP_TOGGLE", { id, patch }),
    removeApp: (id) => run("APP_DELETE", { id }),
    updateBranding: (config) => runAsync("BRANDING_SAVE", { config }),
    saveAppBranding: (id, overlay) => runAsync("APP_BRANDING_SAVE", { id, overlay }),
    publishAppBranding: (id) => runAsync("APP_BRANDING_PUBLISH", { id }),
    publishBranding: () => runAsync("BRANDING_PUBLISH", {}),
    savePolicies: (config) => runAsync("POLICY_SAVE", { config }),
    createABAC: (input) => runAsync("ABAC_CREATE", { input }),
    saveABAC: (id, input) => runAsync("ABAC_SAVE", { id, input }),
    removeABAC: (id) => runAsync("ABAC_DELETE", { id }),
  };
}
