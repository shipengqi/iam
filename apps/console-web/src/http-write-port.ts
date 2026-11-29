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
}

export function createHttpWritePort(api: AdminHttpApi): HttpWritePort {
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
          return api.setUserStatus(spec.params.id, spec.params.status);
        case "USER_DELETE":
          return api.deleteUser(spec.params.id);
        case "USER_PASSWORD_RESET":
          return api.resetUserPassword(spec.params.id, spec.params.newPassword);
        case "USER_ORGS_UPDATE":
          return api.setUserOrgs(spec.params.id, spec.params.orgIds);
        case "ROLE_CREATE":
          return api.createRole(spec.params);
        case "ROLE_PERMISSIONS_SAVE": {
          // 后端 grantPermission 每次只收一个 permission_id：逐个提交，任一失败即上抛。
          for (const permissionID of spec.params.permissions) {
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
        case "SCIM_TOKEN_CREATE":
          return api.createScimToken(spec.params.name);
        case "SCIM_TOKEN_REVOKE":
          return api.revokeScimToken(spec.params.id);
        default:
          // localOnly 的意图永远不会走到这里；显式失败而不是静默假装成功。
          throw new Error(`${spec.intent} 没有 HTTP 端点`);
      }
    },
  };
}
