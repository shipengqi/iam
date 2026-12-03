// 共享视图（品牌外壳 / 登录卡片）文案的唯一来源。
// 边界：这里只放视图自己渲染的文案；locale 探测、持久化、语言切换属于宿主应用职责。
// 主入口保持纯 TS，Node 测试可直接导入。

export const sharedZhCN = {
  "theme.toggle": "切换主题", "theme.light": "浅色", "theme.dark": "深色",
  "locale.switch": "切换语言",
  "brand.headline1": "欢迎回到", "brand.headline2": "你的工作空间",
  "brand.desc": "一次登录，进入全部已授权应用。", "brand.defaultTenant": "默认租户",
  "login.title": "登录", "login.subtitle": "使用手机号、邮箱或用户名继续。",
  "login.submit": "登录", "login.submitting": "正在登录…",
  "login.passkey": "Passkey 登录", "login.register": "注册账号", "login.forgot": "忘记密码",
  "common.identifier": "账号", "common.identifierPlaceholder": "手机号 / 邮箱 / 用户名",
  "common.password": "密码", "common.passwordPlaceholder": "输入密码",
  "captcha.preview": "验证码", "captcha.behaviorPreview": "点选验证码",
} as const;

export type SharedMessageKey = keyof typeof sharedZhCN;

export const sharedEnUS: Record<SharedMessageKey, string> = {
  "theme.toggle": "Toggle theme", "theme.light": "Light", "theme.dark": "Dark",
  "locale.switch": "Switch language",
  "brand.headline1": "Welcome back", "brand.headline2": "to your workspace",
  "brand.desc": "One sign-in for all your authorized apps.", "brand.defaultTenant": "Default tenant",
  "login.title": "Sign in", "login.subtitle": "Continue with your phone, email, or username.",
  "login.submit": "Sign in", "login.submitting": "Signing in…",
  "login.passkey": "Sign in with Passkey", "login.register": "Create an account", "login.forgot": "Forgot password?",
  "common.identifier": "Account", "common.identifierPlaceholder": "Phone / email / username",
  "common.password": "Password", "common.passwordPlaceholder": "Enter your password",
  "captcha.preview": "Captcha", "captcha.behaviorPreview": "Click captcha",
};

/**
 * 视图取文案的单一入口：宿主注入优先，其次按 locale 取共享字典，最后回落到中文。
 * 宿主无需认识内置字典，也无需为预览再维护一份文案。
 */
export function sharedMessage(
  locale: string | undefined,
  key: string,
  injected?: (key: string) => string | undefined,
): string {
  const dict: Record<string, string | undefined> = locale === "en-US" ? sharedEnUS : sharedZhCN;
  return injected?.(key) ?? dict[key] ?? sharedZhCN[key as SharedMessageKey] ?? key;
}
