// 一个领域概念一个状态词汇。wire 值只在 adapter 处解释一次；
// 视图只接收已收口的联合类型，不再接收任意字符串 + 页面级 label map。

/** 用户账号：后端 active/suspended，管理 UI 只呈现 active/disabled。 */
export type AccountStatus = "active" | "disabled";
/** 运行时客户端（apps）：wire active/disabled。 */
export type ClientStatus = "active" | "disabled";
export type OrganizationStatus = "active" | "disabled";
export type ProviderStatus = "active" | "disabled";
export type WebhookStatus = "active" | "disabled";
export type AuditResult = "success" | "failure";

/** 成员暂停是另一领域事实（组织成员关系），绝不复用 AccountStatus。 */
export type MembershipStatus = "active" | "suspended";

export type EnabledStatus = "active" | "disabled";
export type StatusValue = EnabledStatus | AuditResult;

/**
 * 唯一的 fail-closed 点：只有 wire 的 "active" 才读作正常。
 * suspended 与一切未知值在 adapter 处一次收口为 disabled，绝不流到页面。
 */
function enabledFromWire(wire: unknown): EnabledStatus {
  return wire === "active" ? "active" : "disabled";
}

export function accountStatusFromWire(wire: unknown): AccountStatus {
  return enabledFromWire(wire);
}

export function clientStatusFromWire(wire: unknown): ClientStatus {
  return enabledFromWire(wire);
}

export function organizationStatusFromWire(wire: unknown): OrganizationStatus {
  return enabledFromWire(wire);
}

export function providerStatusFromWire(wire: unknown): ProviderStatus {
  return enabledFromWire(wire);
}

/** 账号写方向：UI 的 disabled 只有这一处翻译成后端 suspended。 */
export function accountStatusToWire(status: AccountStatus): "active" | "suspended" {
  return status === "active" ? "active" : "suspended";
}

/** 客户端写方向：wire 本身就是 active/disabled。 */
export function clientStatusToWire(status: ClientStatus): "active" | "disabled" {
  return status === "active" ? "active" : "disabled";
}

export function nextStatus<T extends EnabledStatus>(current: T): T {
  return (current === "active" ? "disabled" : "active") as T;
}

export interface StatusPresentation {
  tone: "active" | "disabled" | "failure";
  label: string;
}

/** 状态文案与圆点样式的唯一声明处；页面不再传 label map。 */
const PRESENTATION: Record<StatusValue, StatusPresentation> = {
  active: { tone: "active", label: "正常" },
  disabled: { tone: "disabled", label: "已停用" },
  success: { tone: "active", label: "成功" },
  failure: { tone: "failure", label: "失败" },
};

export function statusPresentation(value: StatusValue): StatusPresentation {
  return PRESENTATION[value];
}

export function statusLabel(value: StatusValue): string {
  return statusPresentation(value).label;
}
