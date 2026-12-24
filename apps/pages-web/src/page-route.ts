// 托管页路由解析：合法页面键才认，未知地址交给调用方呈现显式错误态，
// 不再静默回落到 login（用户会以为自己未登录）。纯模块，测试与 App 共用。

import type { PageKey } from "./types.ts";

export const PAGE_KEYS: readonly PageKey[] = [
  "login", "register", "forgot-password", "reset-password", "verify-email", "mfa", "passkey", "consent", "account", "error",
];

export function resolvePage(pathname: string, search: string): PageKey | null {
  const path = pathname.replace(/^\/+/, "").split("/")[0];
  const fromPath = PAGE_KEYS.find((key) => key === path);
  if (fromPath) return fromPath;
  const fromQuery = new URLSearchParams(search).get("page");
  return PAGE_KEYS.find((key) => key === fromQuery) ?? null;
}
