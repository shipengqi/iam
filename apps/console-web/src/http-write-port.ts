// HTTP 写 adapter：live 模式唯一调用 admin API 的地方。
// 领域规则（组织级联、成员数、路径、last_login 等）全部由服务端负责，
// 客户端只负责把 spec 的参数映射成请求。

import type { HttpWritePort, WriteSpec } from "./write-ports.ts";

/** 只声明 live 意图真正用到的 admin API 原语，避免 adapter 依赖整个 api 模块。 */
export interface AdminHttpApi {
  createOrg(input: { name: string; code: string; parentId?: string }): Promise<unknown>;
  deleteOrg(id: string): Promise<unknown>;
  createUser(input: { username: string; password: string; displayName: string; email?: string; orgIds?: string[] }): Promise<unknown>;
  setUserStatus(id: string, status: string): Promise<unknown>;
  deleteUser(id: string): Promise<unknown>;
  setUserOrgs(id: string, orgIds: string[]): Promise<unknown>;
  resetUserPassword(id: string, newPassword: string): Promise<unknown>;
  logoutAll(id: string): Promise<unknown>;
  createRole(input: { name: string; scope: string }): Promise<unknown>;
  grantPermission(roleID: string, permissionID: string): Promise<unknown>;
  createBinding(input: { roleId: string; userId: string; orgId?: string; inherit: boolean }): Promise<unknown>;
  deleteBinding(id: string): Promise<unknown>;
  createPermission(input: { code: string; resource: string; action: string; description: string }): Promise<unknown>;
  deletePermission(id: string): Promise<unknown>;
  createIdP(input: { key: string; name: string; type: string; callback: string }): Promise<unknown>;
  updateProvider(key: string, input: { name?: string; config?: Record<string, unknown>; status?: string }): Promise<unknown>;
  deleteProvider(key: string): Promise<unknown>;
  createScimToken(name: string): Promise<{ token: string }>;
  revokeScimToken(id: string): Promise<unknown>;
  createIdentityMapping(input: {
    userId: string; providerKey: string; subject: string; email?: string; emailVerified?: boolean;
  }): Promise<unknown>;
  createApp(input: {
    name: string; clientID: string; clientType?: string; tokenEndpointAuthMethod?: string;
    redirectURIs: string[]; status?: string;
  }): Promise<unknown>;
  updateApp(id: string, patch: { status?: string; name?: string }): Promise<unknown>;
  deleteApp(id: string): Promise<unknown>;
}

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
          // 账号领域状态是 active/suspended；disabled 只是 UI 词汇。
          return api.setUserStatus(spec.params.id, spec.params.status === "disabled" ? "suspended" : "active");
        case "USER_DELETE":
          return api.deleteUser(spec.params.id);
        case "USER_PASSWORD_RESET":
          return api.resetUserPassword(spec.params.id, spec.params.newPassword);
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
        case "ROLE_BINDING_ADD":
          return api.createBinding({
            roleId: spec.params.roleId,
            userId: spec.params.binding.userId,
            orgId: spec.params.binding.orgId,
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
            ...(spec.params.status ? { status: spec.params.status === "disabled" ? "disabled" : "active" } : {}),
          });
        case "APP_TOGGLE":
          return api.updateApp(spec.params.id, { status: spec.params.status === "active" ? "active" : "disabled" });
        case "APP_DELETE":
          return api.deleteApp(spec.params.id);
        default:
          // localOnly 的意图永远不会走到这里；显式失败而不是静默假装成功。
          throw new Error(`${spec.intent} 没有 HTTP 端点`);
      }
    },
  };
}
