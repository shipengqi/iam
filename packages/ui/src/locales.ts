// 平台实际支持的语言：i18n 字典、登录页切换器与品牌配置共用这一份真相。
// 放在纯 TS 模块里，Node 测试与领域层消费它时不必经过 React 运行时。

export type Locale = "zh-CN" | "en-US";

export const DEFAULT_LOCALE: Locale = "zh-CN";

/** 声明顺序即展示顺序；新增语言必须同时补上对应字典。 */
export const LOCALES: Locale[] = ["zh-CN", "en-US"];

/** 语言自称，不随界面语言变化——选择器里写「中文 / English」而不是「Chinese / 英文」。 */
export const LOCALE_LABELS: Record<Locale, string> = { "zh-CN": "中文", "en-US": "English" };

/**
 * 把任意标签收敛到平台支持的语言：按主语言前缀匹配（en-GB → en-US），
 * 不支持的语言返回 null，由调用方决定回落，绝不静默当成默认语言。
 */
export function resolveLocale(value: string | null | undefined): Locale | null {
  if (!value) return null;
  const tag = value.trim().toLowerCase();
  if (tag.startsWith("zh")) return "zh-CN";
  if (tag.startsWith("en")) return "en-US";
  return null;
}
