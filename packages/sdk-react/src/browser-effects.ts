// 生产 adapter：AuthEffects 的浏览器实现。零状态，只做副作用与 WebAuthn 桥接。
// passkey 分支按需动态 import，避免 Node 测试触碰浏览器认证器。

import type { AuthEffects, PasskeyCeremony } from "./ports.ts";

export function createBrowserEffects(
  navigate: (screen: "mfa" | "login" | "verify-email") => void,
): AuthEffects {
  return {
    assign: (url) => {
      window.location.assign(url);
    },
    navigate,
    passkey: async (options: Record<string, unknown>, kind: PasskeyCeremony) => {
      const { createPasskey, getPasskey } = await import("@iam/sdk-js");
      return kind === "create" ? createPasskey(options) : getPasskey(options);
    },
  };
}
