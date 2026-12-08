/** 挑战图片字段统一归一为可渲染的 data URL（兼容只带 base64 的旧响应）。 */
export function captchaImageSrc(value?: string): string | undefined {
  if (!value) return undefined;
  return value.startsWith("data:") ? value : `data:image/png;base64,${value}`;
}
