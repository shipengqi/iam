// 授权回调终态的唯一解析处（RFC 6749 §4.1.2.1）。
// 一个重定向回到 RP 的响应只有三种终态：成功（code + state）、失败（error）、
// 根本不是回调。三者之外没有第四种，也不允许把「失败」当成「不是回调」——
// 那会让 `?error=access_denied` 被当作未登录再跳一次登录页，形成无限跳转。
// console-web 与 SDK 直接模式都从这里读终态，错误码/描述的语义只定义一次。

import { IAMError } from "./envelope.ts";

export interface AuthorizationCallbackSuccess {
  kind: "code";
  code: string;
  state: string;
}

export interface AuthorizationCallbackError {
  kind: "error";
  /** OAuth 标准错误标识（access_denied、server_error…），保持原样小写。 */
  error: string;
  /** 服务端给出的可展示描述；缺省为空串。 */
  description: string;
}

export type AuthorizationCallback =
  | { kind: "none" }
  | AuthorizationCallbackSuccess
  | AuthorizationCallbackError;

/**
 * 读取授权回调终态。缺省从当前页面 search 读取（调用方也可显式传入，便于测试）。
 * `error` 优先于 `code`：规范里错误响应不含 code，同时出现即视为失败，
 * 绝不尝试用 code 换 token。
 */
export function readAuthorizationCallback(search?: string): AuthorizationCallback {
  const raw = search ?? (typeof window === "undefined" ? "" : window.location.search);
  const params = new URLSearchParams(raw);
  const error = params.get("error") || "";
  if (error) {
    return { kind: "error", error, description: params.get("error_description") || "" };
  }
  const code = params.get("code") || "";
  const state = params.get("state") || "";
  return code && state ? { kind: "code", code, state } : { kind: "none" };
}

/**
 * 把失败终态变成可上抛的错误：code 用 OAuth 标识的大写形式（与 requestOAuth 一致），
 * 描述留在 details 里供调用方记录；文案优先用服务端 description，缺省给通用中文。
 */
export function authorizationCallbackFailure(outcome: AuthorizationCallbackError): IAMError {
  return new IAMError(
    outcome.description || `授权回调失败：${outcome.error}`,
    outcome.error.toUpperCase(),
    { oauth_error: outcome.error, error_description: outcome.description || undefined },
  );
}
