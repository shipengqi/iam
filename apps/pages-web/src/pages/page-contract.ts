// 托管页适配器的唯一 Interface：纯 TS，类型层即测试面。
// 页面可以是薄适配器，也可以持有表单字段的本地状态；但向领域层交出的只有
// PageProps → ReactNode 与 AuthIntent，不暴露提交状态机或服务端原文。
import type { ReactNode } from "react";
import type { AuthFailure, AuthIntent, AuthResult } from "@iam/sdk-react";
import type { PageKey, PageProps } from "../types.ts";

export const HOSTED_PAGE_KEYS = [
  "login", "register", "forgot-password", "reset-password", "verify-email", "mfa", "passkey", "consent", "account",
] as const satisfies readonly PageKey[];

export type HostedPageKey = (typeof HOSTED_PAGE_KEYS)[number];
export type HostedPage = (props: PageProps) => ReactNode;

type Assert<T extends true> = T;
type IsNever<T> = [T] extends [never] ? true : false;
type HasKey<T, K extends PropertyKey> = K extends keyof T ? true : false;
type MfaIntent = Extract<AuthIntent, { kind: "mfa" }>;

/** 导出即被 typecheck 强制求值：任一条契约漂移都是编译错误。 */
export type PageContractChecks = [
  Assert<IsNever<Exclude<PageKey, HostedPageKey | "error">>>,
  Assert<IsNever<Exclude<HostedPageKey, PageKey>>>,
  // 恢复码不进入 intent：因子由服务端判定，受限重绑由 MFA_RECOVERY_REQUIRED 驱动。
  Assert<HasKey<MfaIntent, "recovery"> extends true ? false : true>,
  Assert<"mfa-required" extends AuthResult["status"] ? true : false>,
  Assert<HasKey<AuthFailure, "message"> extends true ? false : true>,
];
