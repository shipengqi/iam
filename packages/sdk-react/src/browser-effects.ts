// 生产 adapter：AuthEffects 的浏览器实现。零状态，只做副作用转发。
// 文案不属于副作用：状态机只产出安全 key，翻译由宿主在渲染期完成。

import type { AuthEffects } from "./ports.ts";

export function createBrowserEffects(
  navigate: (screen: "mfa" | "login" | "verify-email") => void,
): AuthEffects {
  return {
    assign: (url) => {
      window.location.assign(url);
    },
    navigate,
  };
}
