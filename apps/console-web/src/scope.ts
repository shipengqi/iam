import { t } from "./i18n/index.ts";
import type { Org, RoleBinding } from "./data.ts";

/** A role's scope is either the whole tenant or an Organization (组织) reached
 * through its bindings. It is never a display label and never an org name. */
export type RoleScope =
  | { kind: "tenant" }
  | { kind: "organization"; orgIDs: string[] };

export const tenantScope: RoleScope = { kind: "tenant" };
export const organizationScope = (...orgIDs: string[]): RoleScope => ({ kind: "organization", orgIDs });

/** The scope rail and the role form both carry an org id, never a label. */
export function scopeFromSelection(value: string): RoleScope {
  return value === "tenant" ? tenantScope : organizationScope();
}

export function selectionValue(scope: RoleScope): string {
  return scope.kind === "tenant" ? "tenant" : scope.orgIDs[0] ?? "organization";
}

/** Derive an org-scoped role's orgs from authoritative bindings. A role with no
 * binding has no org identity yet; the form cannot invent one. */
export function roleScope(scopeType: string, bindings: RoleBinding[]): RoleScope {
  if (scopeType === "tenant") return tenantScope;
  return organizationScope(...bindings.map((binding) => binding.org?.id).filter((id): id is string => !!id));
}

export function inScope(scope: RoleScope, selectedOrgID: string | null): boolean {
  if (!selectedOrgID) return true;
  return scope.kind === "organization" && scope.orgIDs.includes(selectedOrgID);
}

export function scopeLabel(scope: RoleScope, orgs: Org[]): string {
  if (scope.kind === "tenant") return t("roles.scopeTenant");
  const name = scope.orgIDs.map((id) => orgs.find((org) => org.id === id)?.name).filter(Boolean);
  return name.length ? name.join(" / ") : t("roles.scopeOrg");
}

/** Everything the admin API accepts is scope_type; org identity lives in bindings. */
export function toBackendScope(scope: RoleScope): "tenant" | "organization" {
  return scope.kind;
}
