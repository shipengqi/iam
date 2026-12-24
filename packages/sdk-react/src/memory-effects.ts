// 测试 adapter：AuthEffects 的内存实现，记录 assign / navigate / passkey 调用供断言。

import type { AuthEffects, PasskeyCeremony } from "./ports.ts";

export interface MemoryAuthEffects extends AuthEffects {
  assigns: string[];
  navigations: string[];
  passkeyCalls: Array<{ options: Record<string, unknown>; kind: PasskeyCeremony }>;
}

export function createMemoryEffects(
  passkeyHandler?: (options: Record<string, unknown>, kind: PasskeyCeremony) => Promise<Record<string, unknown>>,
): MemoryAuthEffects {
  const assigns: string[] = [];
  const navigations: string[] = [];
  const passkeyCalls: Array<{ options: Record<string, unknown>; kind: PasskeyCeremony }> = [];
  return {
    assigns,
    navigations,
    passkeyCalls,
    assign(url: string): void {
      assigns.push(url);
    },
    navigate(screen: "mfa" | "login" | "verify-email"): void {
      navigations.push(screen);
    },
    async passkey(options: Record<string, unknown>, kind: PasskeyCeremony): Promise<Record<string, unknown>> {
      passkeyCalls.push({ options, kind });
      if (passkeyHandler) return passkeyHandler(options, kind);
      return { id: "cred-1", type: "public-key" };
    },
  };
}
