// 角色权限目标集合的深 module：一次保存表达「把角色权限设为 X」。
// module 拥有差集、稳定排序、逐步提交与部分失败的显式结果；
// 服务端只有单条 grant/revoke 端点且无原子替换接口，绝不把部分生效说成成功。
// 调用方只注入按 routeID 绑定好的两个原语，不感知后端 wire 细节。

import { toConsoleError } from "./console-error.ts";
import type { PartialWrite } from "./write-ports.ts";

export interface PermissionPlan {
  grants: string[];
  revokes: string[];
}

/** 差集与排序的唯一 owner：同一输入永远得到同一提交顺序。 */
export function planRolePermissions(current: readonly string[], target: readonly string[]): PermissionPlan {
  const have = new Set(current);
  const want = new Set(target);
  return {
    grants: [...want].filter((code) => !have.has(code)).sort(),
    revokes: [...have].filter((code) => !want.has(code)).sort(),
  };
}

export interface RolePermissionsDeps {
  roleID: string;
  current: readonly string[];
  target: readonly string[];
  resolveID: (code: string) => string | undefined;
  grant(roleID: string, permissionID: string): Promise<unknown>;
  revoke(roleID: string, permissionID: string): Promise<unknown>;
}

export interface RolePermissionsApplied extends PartialWrite {
  appliedKinds: { grants: string[]; revokes: string[] };
  pendingKinds: { grants: string[]; revokes: string[] };
}

async function applyOne(
  deps: RolePermissionsDeps,
  operation: "grant" | "revoke",
  code: string,
  applied: { grants: string[]; revokes: string[] },
  appliedKinds: { grants: string[]; revokes: string[] },
  rest: PermissionPlan,
): Promise<RolePermissionsApplied | null> {
  const id = deps.resolveID(code) ?? code;
  try {
    if (operation === "grant") await deps.grant(deps.roleID, id);
    else await deps.revoke(deps.roleID, id);
    applied[operation === "grant" ? "grants" : "revokes"].push(code);
    appliedKinds[operation === "grant" ? "grants" : "revokes"].push(code);
    return null;
  } catch (error) {
    // 先授予后撤销：失败点之后的动作都未提交，逐项报告而不是静默吞掉。
    const pendingGrants = operation === "grant" ? [code, ...rest.grants] : rest.grants;
    const pendingRevokes = operation === "revoke" ? [code, ...rest.revokes] : rest.revokes;
    return {
      partial: true,
      applied: [...applied.grants.map((item) => `grant:${item}`), ...applied.revokes.map((item) => `revoke:${item}`)],
      pending: [...pendingGrants.map((item) => `grant:${item}`), ...pendingRevokes.map((item) => `revoke:${item}`)],
      failed: { operation, code: toConsoleError(error).code },
      appliedKinds,
      pendingKinds: { grants: pendingGrants, revokes: pendingRevokes },
    };
  }
}

/** 按计划提交一次目标集合；全部成功返回目标集合，部分失败返回 PartialWrite。 */
export async function setRolePermissions(deps: RolePermissionsDeps): Promise<unknown> {
  const plan = planRolePermissions(deps.current, deps.target);
  const applied = { grants: [] as string[], revokes: [] as string[] };
  const appliedKinds = { grants: [] as string[], revokes: [] as string[] };

  for (const [index, code] of plan.grants.entries()) {
    const rest = { grants: plan.grants.slice(index + 1), revokes: plan.revokes };
    const partial = await applyOne(deps, "grant", code, applied, appliedKinds, rest);
    if (partial) return partial;
  }
  for (const [index, code] of plan.revokes.entries()) {
    const rest = { grants: [] as string[], revokes: plan.revokes.slice(index + 1) };
    const partial = await applyOne(deps, "revoke", code, applied, appliedKinds, rest);
    if (partial) return partial;
  }
  return deps.target;
}
