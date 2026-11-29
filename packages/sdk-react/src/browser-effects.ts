// 生产 adapter：AuthEffects 的浏览器实现。零状态，只做副作用转发。

import type { AuthEffects } from "./ports.ts";

export function createBrowserEffects(
  navigate: (screen: "mfa" | "login") => void,
  t: (key: string, fallback?: string) => string,
): AuthEffects {
  return {
    assign: (url) => {
      window.location.assign(url);
    },
    navigate,
    t,
  };
}

const _browserAdapter: (navigate: (screen: "mfa" | "login") => void, t: (key: string, fallback?: string) => string) => AuthEffects = createBrowserEffects;
void _browserAdapter;
