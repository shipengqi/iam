// @iam/sdk-react：认证提交深模块 + 定稿的 React 绑定。
// 核心 auth-transaction.ts 零运行时依赖；React 绑定按需从 react.tsx 引入。

export * from "./auth-transaction.ts";
export { IamProvider, useAuth } from "./react.tsx";
export type { IamProviderProps } from "./react.tsx";
export { createSdkOperations } from "./sdk-operations.ts";
export { createBrowserEffects } from "./browser-effects.ts";
export { createMemoryOperations } from "./memory-operations.ts";
export type { MemoryAuthOperations } from "./memory-operations.ts";
export { createMemoryEffects } from "./memory-effects.ts";
export type { MemoryAuthEffects } from "./memory-effects.ts";
