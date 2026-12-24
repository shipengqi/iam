// HTTP 写 adapter：live 模式唯一向 admin API 发送写请求的地方。
// 每个 live routeID 在此直接把生成的契约路径/方法与 WriteParams 序列化成 wire 请求，
// 不再经由 api.ts 的第二层写方法重复解包与重组。

import { INTENTS, ROUTES, path, type PathVars } from "./admin-contract.generated.ts";
import { toBackendScope } from "./scope.ts";
import { accountStatusToWire, clientStatusToWire, webhookStatusToWire } from "./status.ts";
import type { HttpWritePort, LiveIntent, WriteIntent, WriteParams, WriteSpec } from "./write-ports.ts";

/** 单一 HTTP 传输 seam：生产注入 api.ts 的 request，测试注入内存记录器。 */
export type HttpTransport = <T = unknown>(endpoint: string, init?: RequestInit) => Promise<T>;

/** 类型层穷举：每个 live intent 声明的每个 routeID 都必须有绑定。 */
type LiveRouteID = (typeof INTENTS)[LiveIntent]["routeIDs"][number];
type RouteExecutor = (transport: HttpTransport, params: unknown) => Promise<unknown>;

function p<K extends WriteIntent>(params: unknown, _intent: K): WriteParams[K] {
  // WriteSpec 的判别式保证 intent 与 params 同源；这里的断言只跨过表查找的间接层。
  return params as WriteParams[K];
}

function send(
  transport: HttpTransport,
  routeID: LiveRouteID,
  vars: PathVars = {},
  body?: unknown,
): Promise<unknown> {
  const init: RequestInit = { method: ROUTES[routeID].method };
  if (body !== undefined) init.body = JSON.stringify(body);
  return transport(path(routeID, vars), init);
}

/** 路由绑定的唯一声明：键来自生成的 routeID，直连契约路径与 wire 负载。 */
const ROUTE_EXECUTORS = {
  createOrg: (transport, params) => {
    const input = p(params, "ORG_CREATE");
    return send(transport, "createOrg", {}, {
      name: input.name,
      code: input.code,
      ...(input.parentId ? { parent_id: input.parentId } : {}),
    });
  },
  updateOrgMFAPolicy: (transport, params) => {
    const { id, policy } = p(params, "ORG_MFA_SAVE");
    return send(transport, "updateOrgMFAPolicy", { id }, policy);
  },
  deleteOrg: (transport, params) => send(transport, "deleteOrg", { id: p(params, "ORG_DELETE").id }),
  createUser: (transport, params) => {
    const input = p(params, "USER_CREATE");
    return send(transport, "createUser", {}, {
      username: input.username,
      password: input.password,
      display_name: input.name,
      ...(input.email ? { email: input.email } : {}),
      ...(input.orgIds?.length ? { org_ids: input.orgIds } : {}),
    });
  },
  updateUser: (transport, params) => {
    const { id, patch } = p(params, "USER_UPDATE");
    return send(transport, "updateUser", { id }, {
      ...(patch.displayName !== undefined ? { display_name: patch.displayName } : {}),
      ...(patch.avatarUrl !== undefined ? { avatar_url: patch.avatarUrl } : {}),
    });
  },
  bindUserPhone: (transport, params) => {
    const { id, phone } = p(params, "USER_PHONE_UPDATE");
    return send(transport, "bindUserPhone", { id }, { phone });
  },
  bindUserEmail: (transport, params) => {
    const { id, email } = p(params, "USER_EMAIL_UPDATE");
    return send(transport, "bindUserEmail", { id }, { email });
  },
  setUserStatus: (transport, params) => {
    const { id, status } = p(params, "USER_STATUS");
    // 账号领域状态是 active/suspended；翻译只由共享 mapper 完成。
    return send(transport, "setUserStatus", { id }, { status: accountStatusToWire(status) });
  },
  deleteUser: (transport, params) => send(transport, "deleteUser", { id: p(params, "USER_DELETE").id }),
  resetUserPassword: (transport, params) => {
    const { id, newPassword } = p(params, "USER_PASSWORD_RESET");
    return send(transport, "resetUserPassword", { id }, { new_password: newPassword });
  },
  unlockUser: (transport, params) => send(transport, "unlockUser", { id: p(params, "USER_UNLOCK").id }),
  resendUserEmailVerification: (transport, params) => send(
    transport, "resendUserEmailVerification", { id: p(params, "USER_EMAIL_RESEND").id },
  ),
  markUserEmailVerified: (transport, params) => {
    const { id, email } = p(params, "USER_EMAIL_VERIFY");
    return send(transport, "markUserEmailVerified", { id }, { email });
  },
  logoutAllUser: (transport, params) => send(transport, "logoutAllUser", { id: p(params, "USER_FORCE_LOGOUT").id }),
  setUserOrgs: (transport, params) => {
    const { id, orgIds } = p(params, "USER_ORGS_UPDATE");
    return send(transport, "setUserOrgs", { id }, { org_ids: orgIds });
  },
  createRole: (transport, params) => {
    const input = p(params, "ROLE_CREATE");
    return send(transport, "createRole", {}, {
      // 后端 RoleInput 必填 code；console 表单只收集名称与范围，据此生成稳定 code。
      code: input.name.trim().toLowerCase().replace(/\s+/g, "-"),
      name: input.name,
      // 组织身份由后续绑定表达，scope_type 只声明角色的作用范围类型。
      scope_type: toBackendScope(input.scope),
    });
  },
  updateRole: (transport, params) => {
    const input = p(params, "ROLE_UPDATE");
    return send(transport, "updateRole", { id: input.id }, {
      code: input.code,
      name: input.name,
      description: input.description,
      parent_id: input.parentId,
      scope_type: toBackendScope(input.scope),
    });
  },
  setRolePermissions: (transport, params) => {
    const input = p(params, "ROLE_PERMISSIONS_SET");
    return send(transport, "setRolePermissions", { id: input.id }, {
      current_permission_ids: input.current,
      permission_ids: input.permissions,
    });
  },
  createBinding: (transport, params) => {
    const input = p(params, "ROLE_BINDING_ADD");
    return send(transport, "createBinding", {}, {
      role_id: input.roleId,
      user_id: input.binding.userId,
      ...(input.binding.org?.id ? { org_id: input.binding.org.id } : {}),
      inherit: input.binding.inherit,
    });
  },
  deleteBinding: (transport, params) => send(transport, "deleteBinding", { id: p(params, "ROLE_BINDING_REMOVE").bindingId }),
  createRoleExclusion: (transport, params) => {
    const { roleAId, roleBId } = p(params, "ROLE_EXCLUSION_CREATE");
    return send(transport, "createRoleExclusion", {}, { role_a_id: roleAId, role_b_id: roleBId });
  },
  deleteRoleExclusion: (transport, params) => send(transport, "deleteRoleExclusion", { id: p(params, "ROLE_EXCLUSION_DELETE").id }),
  createGroupBinding: (transport, params) => {
    const { groupId, roleId } = p(params, "GROUP_BINDING_ADD");
    return send(transport, "createGroupBinding", {}, { group_id: groupId, role_id: roleId });
  },
  deleteGroupBinding: (transport, params) => send(transport, "deleteGroupBinding", { id: p(params, "GROUP_BINDING_REMOVE").id }),
  createPermission: (transport, params) => {
    const { input } = p(params, "PERMISSION_CREATE");
    return send(transport, "createPermission", {}, {
      code: input.code,
      resource: input.resource,
      action: input.action,
      ...(input.effect ? { effect: input.effect } : {}),
      description: input.description,
    });
  },
  deletePermission: (transport, params) => send(transport, "deletePermission", { id: p(params, "PERMISSION_DELETE").id }),
  createIdP: (transport, params) => {
    const input = p(params, "IDP_CREATE");
    const config = input.config && Object.keys(input.config).length > 0
      ? input.config
      : { callback_url: input.callback };
    return send(transport, "createIdP", {}, {
      key: input.key,
      name: input.name,
      type: input.type,
      config,
    });
  },
  updateIdP: (transport, params) => {
    const { key, patch } = p(params, "IDP_SAVE");
    return send(transport, "updateIdP", { key }, {
      ...(patch.name ? { name: patch.name } : {}),
      ...(patch.status ? { status: patch.status } : {}),
      ...(patch.config ? { config: patch.config } : {}),
    });
  },
  deleteIdP: (transport, params) => send(transport, "deleteIdP", { key: p(params, "IDP_DELETE").key }),
  createIdentityMapping: (transport, params) => {
    const input = p(params, "IDENTITY_MAPPING_PREBIND");
    return send(transport, "createIdentityMapping", {}, {
      user_id: input.userId,
      provider_key: input.providerKey,
      subject: input.subject,
      ...(input.email ? { email: input.email } : {}),
      ...(input.emailVerified === undefined ? {} : { email_verified: input.emailVerified }),
    });
  },
  createSCIMToken: (transport, params) => send(transport, "createSCIMToken", {}, { name: p(params, "SCIM_TOKEN_CREATE").name }),
  revokeSCIMToken: (transport, params) => send(transport, "revokeSCIMToken", { id: p(params, "SCIM_TOKEN_REVOKE").id }),
  createApp: (transport, params) => {
    const input = p(params, "APP_CREATE");
    const clientType = input.clientType ?? "public";
    // 后端要求 client_type 与 token_endpoint_auth_method 严格配对：
    // confidential 只接受 client_secret_basic，public 只接受 none。
    const authMethod = input.tokenEndpointAuthMethod ?? (clientType === "confidential" ? "client_secret_basic" : "none");
    return send(transport, "createApp", {}, {
      name: input.name,
      client_id: input.clientId,
      client_type: clientType,
      token_endpoint_auth_method: authMethod,
      redirect_uris: input.redirectURIs?.length ? input.redirectURIs : [input.callback],
      ...(input.status ? { status: clientStatusToWire(input.status) } : {}),
    });
  },
  updateApp: (transport, params) => {
    const input = p(params, "APP_TOGGLE");
    return send(transport, "updateApp", { id: input.id }, {
      ...(input.status ? { status: clientStatusToWire(input.status) } : {}),
      ...(input.patch ?? {}),
    });
  },
  deleteApp: (transport, params) => send(transport, "deleteApp", { id: p(params, "APP_DELETE").id }),
  updateOwnTenantConfig: (transport, params) => send(transport, "updateOwnTenantConfig", {}, p(params, "POLICY_SAVE").config),
  createABACPolicy: (transport, params) => send(transport, "createABACPolicy", {}, p(params, "ABAC_CREATE").input),
  updateABACPolicy: (transport, params) => {
    const { id, input } = p(params, "ABAC_SAVE");
    return send(transport, "updateABACPolicy", { id }, input);
  },
  deleteABACPolicy: (transport, params) => send(transport, "deleteABACPolicy", { id: p(params, "ABAC_DELETE").id }),
  saveBrandingDraft: (transport, params) => {
    // 管理端元数据不进入 wire：后端只接受 packages/ui 的品牌字段。
    const { draftVersion: _draftVersion, publishedAt: _publishedAt, ...wire } = p(params, "BRANDING_SAVE").config;
    return send(transport, "saveBrandingDraft", {}, wire);
  },
  publishBranding: (transport) => send(transport, "publishBranding"),
  saveAppBrandingDraft: (transport, params) => {
    const { id, overlay } = p(params, "APP_BRANDING_SAVE");
    return send(transport, "saveAppBrandingDraft", { id }, overlay);
  },
  publishAppBranding: (transport, params) => send(transport, "publishAppBranding", { id: p(params, "APP_BRANDING_PUBLISH").id }),
  createWebhook: (transport, params) => {
    const input = p(params, "WEBHOOK_CREATE");
    return send(transport, "createWebhook", {}, {
      url: input.url,
      events: input.events,
      secret: input.secret ?? "",
      ...(input.status ? { status: webhookStatusToWire(input.status) } : {}),
    });
  },
  updateWebhook: (transport, params) => {
    const { id, status } = p(params, "WEBHOOK_TOGGLE");
    // 启停只需 status；后端 Update 支持局部更新，保留原 url/events/secret。
    return send(transport, "updateWebhook", { id }, { ...(status ? { status: webhookStatusToWire(status) } : {}) });
  },
  deleteWebhook: (transport, params) => send(transport, "deleteWebhook", { id: p(params, "WEBHOOK_DELETE").id }),
  testWebhook: (transport, params) => send(transport, "testWebhook", { id: p(params, "WEBHOOK_TEST").id }),
} satisfies Record<LiveRouteID, RouteExecutor>;

export function createHttpWritePort(transport: HttpTransport): HttpWritePort {
  return {
    async perform(spec: WriteSpec): Promise<unknown> {
      const routeID = INTENTS[spec.intent].routeID;
      if (!routeID) throw new Error(`intent ${spec.intent} has no write route`);
      const executor: RouteExecutor = ROUTE_EXECUTORS[routeID as LiveRouteID];
      if (!executor) throw new Error(`no write binding for route ${routeID}`);
      return executor(transport, spec.params);
    },
  };
}
