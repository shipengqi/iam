// 测试 adapter：AuthEffects 的内存实现，记录 assign / navigate 调用供断言。

import type { AuthEffects } from "./ports.ts";

export interface MemoryAuthEffects extends AuthEffects {
  assigns: string[];
  navigations: string[];
}

export function createMemoryEffects(): MemoryAuthEffects {
  const assigns: string[] = [];
  const navigations: string[] = [];
  return {
    assigns,
    navigations,
    assign(url: string): void {
      assigns.push(url);
    },
    navigate(screen: "mfa" | "login" | "verify-email"): void {
      navigations.push(screen);
    },
  };
}
