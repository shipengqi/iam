/** Webhook 可订阅事件目录；与后端 mq 事件常量及 F2 契约 §3 的事件矩阵一一对应。 */
export const WEBHOOK_EVENTS = [
  { value: "*", label: "integrations.webhookEventAll" },
  { value: "audit.logged", label: "integrations.webhookEventAudit" },
  { value: "domain.changed", label: "integrations.webhookEventDomain" },
  { value: "webhook.deliver", label: "integrations.webhookEventTest" },
] as const;

/** 新建订阅默认只勾选可稳定投递的审计事件。 */
export const DEFAULT_WEBHOOK_EVENTS = ["audit.logged"] as const;
