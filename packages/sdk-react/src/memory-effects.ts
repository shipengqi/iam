// 测试 adapter：AuthEffects 的内存实现，记录 assign / navigate / t 调用供断言。

import type { AuthEffects } from "./ports.ts";

export interface MemoryAuthEffects extends AuthEffects {
  assigns: string[];
  navigations: string[];
  translations: string[];
}

export function createMemoryEffects(): MemoryAuthEffects {
  const assigns: string[] = [];
  const navigations: string[] = [];
  const translations: string[] = [];
  return {
    assigns,
    navigations,
    translations,
    assign(url: string): void {
      assigns.push(url);
    },
    navigate(screen: "mfa" | "login"): void {
      navigations.push(screen);
    },
    t(key: string, fallback?: string): string {
      translations.push(key);
      return fallback ?? key;
    },
  };
}

const _memoryEffectsAdapter: () => AuthEffects = createMemoryEffects;
void _memoryEffectsAdapter;
