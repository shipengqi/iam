// @iam/sdk-react：认证提交深模块 + 定稿的 React 绑定。
// 核心状态机只依赖 error-normalize 读取错误形状与 auth-failure 投影安全文案；React 绑定按需从 react.tsx 引入。

export * from "./auth-transaction.ts";
export { IamProvider, useAuth } from "./react.tsx";
export type { IamProviderProps } from "./react.tsx";
