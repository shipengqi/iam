// HTTP 写 adapter：live 模式唯一调用 admin API 的地方。
// 领域规则（组织级联、成员数、路径、差集与部分失败）由 module 拥有，
// 本 adapter 只把生成的 intent → routeID 绑定翻译成请求参数。

import { INTENTS } from "./admin-contract.generated.ts";
import type { api } from "./api.ts";
import { accountStatusToWire, clientStatusToWire, webhookStatusToWire } from "./status.ts";
import type { HttpWritePort, LiveIntent, WriteIntent, WriteParams, WriteSpec } from "./write-ports.ts";

/**
 * 只取 live 意图真正用到的原语；每个签名来自唯一的 api 模块，
 * 参数形状漂移会在此处直接编译失败，不再有第二份声明。
 */
type AdminApiMethods = Pick<typeof api,
  | "createOrg" | "saveOrgMFAPolicy" | "deleteOrg" | "createUser" | "updateUser" | "bindUserPhone" | "bindUserEmail" | "setUserStatus" | "deleteUser"
  | "unlockUser" | "resendUserEmailVerification" | "markUserEmailVerified" | "setUserOrgs" | "resetUserPassword" | "logoutAll"
  | "createRole" | "updateRole" | "setRolePermissions"
  | "createBinding" | "deleteBinding" | "createRoleExclusion" | "deleteRoleExclusion"
  | "createGroupBinding" | "deleteGroupBinding" | "createPermission" | "deletePermission"
  | "createIdP" | "updateProvider" | "deleteProvider" | "createScimToken"
  | "revokeScimToken" | "createIdentityMapping" | "createApp" | "updateApp" | "deleteApp"
  | "saveOwnTenantConfig" | "saveBranding" | "publishBranding" | "saveAppBrandingDraft" | "publishAppBranding"
  | "createABACPolicy" | "saveABACPolicy" | "deleteABACPolicy"
  | "createWebhook" | "loadWebhooks" | "updateWebhook" | "deleteWebhook" | "testWebhook"
>;

export type AdminHttpApi = {
  [K in keyof AdminApiMethods]: (...args: Parameters<AdminApiMethods[K]>) => Promise<unknown>;
};

/** 类型层穷举：每个 live intent 声明的每个 routeID 都必须有绑定。 */
type LiveRouteID = (typeof INTENTS)[LiveIntent]["routeIDs"][number];
type RouteExecutor = (api: AdminHttpApi, params: unknown, resolvePermissionID?: (code: string) => string | undefined) => Promise<unknown>;
type ResolvePermissionID = (code: string) => string | undefined;

function p<K extends WriteIntent>(params: unknown, _intent: K): WriteParams[K] {
  // WriteSpec 的判别式保证 intent 与 params 同源；这里的断言只跨过表查找的间接层。
  return params as WriteParams[K];
}

/** 路由绑定的唯一声明：键来自生成的 routeID，不再按 intent 写 40 分支 switch。 */
const ROUTE_EXECUTORS = {
  createOrg: (api, params) => api.createOrg(p(params, "ORG_CREATE")),
  updateOrgMFAPolicy: (api, params) => {
    const { id, policy } = p(params, "ORG_MFA_SAVE");
    return api.saveOrgMFAPolicy(id, policy);
  },
  deleteOrg: (api, params) => api.deleteOrg(p(params, "ORG_DELETE").id),
  createUser: (api, params) => {
    const input = p(params, "USER_CREATE");
    return api.createUser({
      username: input.username,
      password: input.password,
      displayName: input.name,
      email: input.email,
      orgIds: input.orgIds,
    });
  },
  updateUser: (api, params) => {
    const input = p(params, "USER_UPDATE");
    return api.updateUser(input.id, input.patch);
  },
  bindUserPhone: (api, params) => {
    const input = p(params, "USER_PHONE_UPDATE");
    return api.bindUserPhone(input.id, input.phone);
  },
  bindUserEmail: (api, params) => {
    const input = p(params, "USER_EMAIL_UPDATE");
    return api.bindUserEmail(input.id, input.email);
  },
  setUserStatus: (api, params) => {
    const input = p(params, "USER_STATUS");
    // 账号领域状态是 active/suspended；翻译只由共享 mapper 完成。
    return api.setUserStatus(input.id, accountStatusToWire(input.status));
  },
  deleteUser: (api, params) => api.deleteUser(p(params, "USER_DELETE").id),
  resetUserPassword: (api, params) => {
    const input = p(params, "USER_PASSWORD_RESET");
    return api.resetUserPassword(input.id, input.newPassword);
  },
  unlockUser: (api, params) => api.unlockUser(p(params, "USER_UNLOCK").id),
  resendUserEmailVerification: (api, params) => api.resendUserEmailVerification(p(params, "USER_EMAIL_RESEND").id),
  markUserEmailVerified: (api, params) => {
    const input = p(params, "USER_EMAIL_VERIFY");
    return api.markUserEmailVerified(input.id, input.email);
  },
  logoutAllUser: (api, params) => api.logoutAll(p(params, "USER_FORCE_LOGOUT").id),
  setUserOrgs: (api, params) => {
    const input = p(params, "USER_ORGS_UPDATE");
    return api.setUserOrgs(input.id, input.orgIds);
  },
  createRole: (api, params) => api.createRole(p(params, "ROLE_CREATE")),
  updateRole: (api, params) => {
    const input = p(params, "ROLE_UPDATE");
    return api.updateRole(input.id, {
      code: input.code, name: input.name, description: input.description,
      parentId: input.parentId, scope: input.scope,
    });
  },
  setRolePermissions: (api, params, resolvePermissionID) => {
    const input = p(params, "ROLE_PERMISSIONS_SET");
    const resolve = (code: string) => resolvePermissionID?.(code) ?? code;
    return api.setRolePermissions(input.id, input.current.map(resolve), input.permissions.map(resolve));
  },
  createBinding: (api, params) => {
    const input = p(params, "ROLE_BINDING_ADD");
    return api.createBinding({
      roleId: input.roleId,
      userId: input.binding.userId,
      orgId: input.binding.org?.id,
      inherit: input.binding.inherit,
    });
  },
  deleteBinding: (api, params) => api.deleteBinding(p(params, "ROLE_BINDING_REMOVE").bindingId),
  createRoleExclusion: (api, params) => {
    const { roleAId, roleBId } = p(params, "ROLE_EXCLUSION_CREATE");
    return api.createRoleExclusion({ roleAId, roleBId });
  },
  deleteRoleExclusion: (api, params) => api.deleteRoleExclusion(p(params, "ROLE_EXCLUSION_DELETE").id),
  createGroupBinding: (api, params) => {
    const input = p(params, "GROUP_BINDING_ADD");
    return api.createGroupBinding({ groupId: input.groupId, roleId: input.roleId });
  },
  deleteGroupBinding: (api, params) => api.deleteGroupBinding(p(params, "GROUP_BINDING_REMOVE").id),
  createPermission: (api, params) => api.createPermission(p(params, "PERMISSION_CREATE").input),
  deletePermission: (api, params) => api.deletePermission(p(params, "PERMISSION_DELETE").id),
  createIdP: (api, params) => api.createIdP(p(params, "IDP_CREATE")),
  updateIdP: (api, params) => {
    const input = p(params, "IDP_SAVE");
    return api.updateProvider(input.key, {
      ...(input.patch.name ? { name: input.patch.name } : {}),
      ...(input.patch.status ? { status: input.patch.status } : {}),
    });
  },
  deleteIdP: (api, params) => api.deleteProvider(p(params, "IDP_DELETE").key),
  createIdentityMapping: (api, params) => api.createIdentityMapping(p(params, "IDENTITY_MAPPING_PREBIND")),
  createSCIMToken: (api, params) => api.createScimToken(p(params, "SCIM_TOKEN_CREATE").name),
  revokeSCIMToken: (api, params) => api.revokeScimToken(p(params, "SCIM_TOKEN_REVOKE").id),
  createApp: (api, params) => {
    const input = p(params, "APP_CREATE");
    const clientType = input.clientType ?? "public";
    return api.createApp({
      name: input.name,
      clientID: input.clientId,
      clientType,
      // 后端要求 client_type 与 token_endpoint_auth_method 严格配对：
      // confidential 只接受 client_secret_basic，public 只接受 none。
      // 省略时必须按 clientType 推导，否则 confidential 应用创建必被服务端拒绝。
      tokenEndpointAuthMethod: input.tokenEndpointAuthMethod ?? (clientType === "confidential" ? "client_secret_basic" : "none"),
      redirectURIs: input.redirectURIs?.length ? input.redirectURIs : [input.callback],
      ...(input.status ? { status: clientStatusToWire(input.status) } : {}),
    });
  },
  updateApp: (api, params) => {
    const input = p(params, "APP_TOGGLE");
    return api.updateApp(input.id, {
      ...(input.status ? { status: clientStatusToWire(input.status) } : {}),
      ...(input.patch ?? {}),
    });
  },
  deleteApp: (api, params) => api.deleteApp(p(params, "APP_DELETE").id),
  updateOwnTenantConfig: (api, params) => api.saveOwnTenantConfig(p(params, "POLICY_SAVE").config),
  createABACPolicy: (api, params) => api.createABACPolicy(p(params, "ABAC_CREATE").input),
  updateABACPolicy: (api, params) => {
    const input = p(params, "ABAC_SAVE");
    return api.saveABACPolicy(input.id, input.input);
  },
  deleteABACPolicy: (api, params) => api.deleteABACPolicy(p(params, "ABAC_DELETE").id),
  saveBrandingDraft: (api, params) => api.saveBranding(p(params, "BRANDING_SAVE").config),
  publishBranding: (api) => api.publishBranding(),
  saveAppBrandingDraft: (api, params) => {
    const { id, overlay } = p(params, "APP_BRANDING_SAVE");
    return api.saveAppBrandingDraft(id, overlay);
  },
  publishAppBranding: (api, params) => api.publishAppBranding(p(params, "APP_BRANDING_PUBLISH").id),
  createWebhook: (api, params) => {
    const input = p(params, "WEBHOOK_CREATE");
    return api.createWebhook({
      url: input.url,
      events: input.events,
      secret: input.secret ?? "",
      ...(input.status ? { status: webhookStatusToWire(input.status) } : {}),
    });
  },
  updateWebhook: (api, params) => {
    const { id, status } = p(params, "WEBHOOK_TOGGLE");
    // 启停只需 status；后端 Update 支持局部更新，保留原 url/events/secret。
    return api.updateWebhook(id, { ...(status ? { status: webhookStatusToWire(status) } : {}) });
  },
  deleteWebhook: (api, params) => api.deleteWebhook(p(params, "WEBHOOK_DELETE").id),
  testWebhook: (api, params) => api.testWebhook(p(params, "WEBHOOK_TEST").id),
} satisfies Record<LiveRouteID, RouteExecutor>;

/**
 * @param resolvePermissionID 将 UI 使用的权限 code 解析成后端可接受的 permission_id。
 *   live 模式下 roles/permissions 来自后端，必须按 id 提交目标集合；
 *   未注入时原样透传（兼容只测参数映射的单测与 code 本就是 id 的场景）。
 */
export function createHttpWritePort(
  api: AdminHttpApi,
  resolvePermissionID?: ResolvePermissionID,
): HttpWritePort {
  function invoke(routeID: LiveRouteID, params: unknown): Promise<unknown> {
    const executor: RouteExecutor = ROUTE_EXECUTORS[routeID];
    if (!executor) throw new Error(`no write binding for route ${routeID}`);
    return executor(api, params, resolvePermissionID);
  }

  return {
    async perform(spec: WriteSpec): Promise<unknown> {
      const decl = INTENTS[spec.intent];
      const routeID = decl.routeID;
      if (!routeID) throw new Error(`intent ${spec.intent} has no write route`);
      return invoke(routeID as LiveRouteID, spec.params);
    },
  };
}
