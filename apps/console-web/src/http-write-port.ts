// HTTP 写 adapter：live 模式唯一调用 admin API 的地方。
// 领域规则（组织级联、成员数、路径、last_login 等）全部由服务端负责，
// 客户端只负责把 spec 的参数映射成请求。

import type { api } from "./api.ts";
import type { HttpWritePort, WriteSpec } from "./write-ports.ts";
import { accountStatusToWire, clientStatusToWire } from "./status.ts";

/**
 * 只取 live 意图真正用到的原语；每个签名来自唯一的 api 模块，
 * 参数形状漂移会在此处直接编译失败，不再有第二份声明。
 */
type AdminApiMethods = Pick<typeof api,
  | "createOrg" | "saveOrgMFAPolicy" | "deleteOrg" | "createUser" | "setUserStatus" | "deleteUser"
  | "unlockUser" | "resendUserEmailVerification" | "markUserEmailVerified" | "setUserOrgs" | "resetUserPassword" | "logoutAll"   | "createRole" | "grantPermission" | "revokePermission"
  | "createBinding" | "deleteBinding" | "createPermission" | "deletePermission"
  | "createIdP" | "updateProvider" | "deleteProvider" | "createScimToken"
  | "revokeScimToken" | "createIdentityMapping" | "createApp" | "updateApp" | "deleteApp"
  | "saveOwnTenantConfig" | "saveBranding" | "publishBranding"
  | "createABACPolicy" | "saveABACPolicy" | "deleteABACPolicy"
>;

// 参数形状必须跟 api.ts 一致；返回值对 adapter 保持未知，
// 测试替身无需伪造后端完整响应结构。
export type AdminHttpApi = {
  [K in keyof AdminApiMethods]: (...args: Parameters<AdminApiMethods[K]>) => Promise<unknown>;
};

/**
 * @param resolvePermissionID 将 UI 使用的权限 code 解析成后端可接受的 permission_id。
 *   live 模式下 roles/permissions 来自后端，必须按 id 提交 grantPermission；
 *   未注入时原样透传（兼容只测参数映射的单测与 code 本就是 id 的场景）。
 */
export function createHttpWritePort(
  api: AdminHttpApi,
  resolvePermissionID?: (code: string) => string | undefined,
): HttpWritePort {
  return {
    transport: "http",
    async perform(spec: WriteSpec): Promise<unknown> {
      switch (spec.intent) {
        case "ORG_CREATE":
          return api.createOrg(spec.params);
        case "ORG_MFA_SAVE":
          return api.saveOrgMFAPolicy(spec.params.id, spec.params.policy);
        case "ORG_DELETE":
          return api.deleteOrg(spec.params.id);
        case "USER_CREATE":
          return api.createUser({
            username: spec.params.username,
            password: spec.params.password,
            displayName: spec.params.name,
            email: spec.params.email,
            orgIds: spec.params.orgIds,
          });
        case "USER_STATUS":
          // 账号领域状态是 active/suspended；翻译只由共享 mapper 完成。
          return api.setUserStatus(spec.params.id, accountStatusToWire(spec.params.status));
        case "USER_DELETE":
          return api.deleteUser(spec.params.id);
        case "USER_PASSWORD_RESET":
          return api.resetUserPassword(spec.params.id, spec.params.newPassword);
        case "USER_UNLOCK": return api.unlockUser(spec.params.id);
        case "USER_EMAIL_RESEND": return api.resendUserEmailVerification(spec.params.id);
        case "USER_EMAIL_VERIFY": return api.markUserEmailVerified(spec.params.id, spec.params.email);
        case "USER_FORCE_LOGOUT":
          return api.logoutAll(spec.params.id);
        case "USER_ORGS_UPDATE":
          return api.setUserOrgs(spec.params.id, spec.params.orgIds);
        case "ROLE_CREATE":
          return api.createRole(spec.params);
        case "ROLE_PERMISSIONS_SAVE": {
          // 后端 grantPermission 每次只收一个 permission_id（UUID）：逐个提交，
          // 任一失败即上抛。UI 勾选的是 permission.code，先经映射转成后端 id，
          // 否则真库会以非法 id 报 404/校验失败。
          for (const code of spec.params.permissions) {
            const permissionID = resolvePermissionID?.(code) ?? code;
            await api.grantPermission(spec.params.id, permissionID);
          }
          return spec.params.permissions;
        }
        case "ROLE_PERMISSIONS_REVOKE": {
          for (const code of spec.params.permissions) {
            const permissionID = resolvePermissionID?.(code) ?? code;
            await api.revokePermission(spec.params.id, permissionID);
          }
          return spec.params.permissions;
        }
        case "ROLE_BINDING_ADD":
          return api.createBinding({
            roleId: spec.params.roleId,
            userId: spec.params.binding.userId,
            orgId: spec.params.binding.org?.id,
            inherit: spec.params.binding.inherit,
          });
        case "ROLE_BINDING_REMOVE":
          return api.deleteBinding(spec.params.bindingId);
        case "PERMISSION_CREATE":
          return api.createPermission(spec.params.input);
        case "PERMISSION_DELETE":
          return api.deletePermission(spec.params.id);
        case "IDP_CREATE":
          return api.createIdP(spec.params);
        case "IDP_SAVE":
          return api.updateProvider(spec.params.key, {
            ...(spec.params.patch.name ? { name: spec.params.patch.name } : {}),
            ...(spec.params.patch.status ? { status: spec.params.patch.status } : {}),
          });
        case "IDP_DELETE":
          return api.deleteProvider(spec.params.key);
        case "IDENTITY_MAPPING_PREBIND":
          return api.createIdentityMapping(spec.params);
        case "SCIM_TOKEN_CREATE":
          return api.createScimToken(spec.params.name);
        case "SCIM_TOKEN_REVOKE":
          return api.revokeScimToken(spec.params.id);
        case "APP_CREATE":
          return api.createApp({
            name: spec.params.name,
            clientID: spec.params.clientId,
            clientType: spec.params.clientType ?? "public",
            tokenEndpointAuthMethod: spec.params.tokenEndpointAuthMethod ?? "none",
            redirectURIs: spec.params.redirectURIs?.length ? spec.params.redirectURIs : [spec.params.callback],
            ...(spec.params.status ? { status: clientStatusToWire(spec.params.status) } : {}),
          });
        case "APP_TOGGLE":
          return api.updateApp(spec.params.id, {
            ...(spec.params.status ? { status: clientStatusToWire(spec.params.status) } : {}),
            ...(spec.params.patch ?? {}),
          });
        case "APP_DELETE":
          return api.deleteApp(spec.params.id);
        case "POLICY_SAVE":
          return api.saveOwnTenantConfig(spec.params.config);
        case "ABAC_CREATE":
          return api.createABACPolicy(spec.params.input);
        case "ABAC_SAVE":
          return api.saveABACPolicy(spec.params.id, spec.params.input);
        case "ABAC_DELETE":
          return api.deleteABACPolicy(spec.params.id);
        case "BRANDING_SAVE":
          return api.saveBranding(spec.params.config);
        case "BRANDING_PUBLISH":
          return api.publishBranding();
        // localOnly 意图由生成契约在 write-transaction 拦下，HTTP adapter 不再枚举它们。
      }
    },
  };
}
