// Envelope 请求 module：把 {success,data,error} 的解析、204 处理与错误语义
// 收进一个 deep implementation。两端（SDK 公共 API / console 管理面）共用它，
// 认证方式（Bearer / SSO Cookie）作为 adapter 注入 headers，不再各自复制样板。

import type { IAMErrorCode } from "./error-code.ts";

export class IAMError extends Error {
  readonly code: IAMErrorCode;
  readonly details?: unknown;
  /** HTTP 状态码。401 是认证失败的权威信号：code 只是语义细化，不能反过来决定要不要刷新。 */
  readonly status?: number;

  // 显式字段赋值而非参数属性：Node 22 的 strip-only 类型剥离不支持 parameter properties，
  // 测试需直接 import 本模块运行 node --test。
  constructor(message: string, code: IAMErrorCode, details?: unknown, status?: number) {
    super(message);
    this.name = "IAMError";
    this.code = code;
    this.details = details;
    this.status = status;
  }
}

// One reader for the error shape this module throws and every consumer sees.
// Callers in console-web and sdk-react used to re-implement this sniffing with
// different assumptions about whether IAMError survives as an instance.
export interface IAMErrorView {
  code: IAMErrorCode;
  message: string;
  details?: unknown;
  status?: number;
}

export function readIAMError(error: unknown, fallbackCode: IAMErrorCode, fallbackMessage: string): IAMErrorView {
  if (error instanceof IAMError) {
    return { code: error.code, message: error.message, details: error.details, status: error.status };
  }
  if (error !== null && typeof error === "object") {
    const candidate = error as { code?: unknown; message?: unknown; details?: unknown; status?: unknown };
    return {
      code: typeof candidate.code === "string" && candidate.code ? candidate.code : fallbackCode,
      message: typeof candidate.message === "string" && candidate.message ? candidate.message : fallbackMessage,
      details: candidate.details,
      status: typeof candidate.status === "number" ? candidate.status : undefined,
    };
  }
  return { code: fallbackCode, message: fallbackMessage };
}

export interface Envelope<T> {
  success: boolean;
  data?: T;
  error?: { code: string; message: string; details?: unknown };
}

export interface EnvelopeRequestInput {
  url: string;
  init?: RequestInit;
  // 认证 adapter：由调用方按信任级别注入（Bearer Token 或 SSO Cookie）。
  headers?: HeadersInit;
  credentials?: RequestCredentials;
}

// requestEnvelope 是唯一解析 seam：任何其他请求代码都应经此，
// 避免 Envelope 解包规则与错误语义在多个 adapter 间漂移。
export async function requestEnvelope<T>(input: EnvelopeRequestInput): Promise<T> {
  const response = await sendEnvelopeRequest(input);
  if (response.status === 204) return undefined as T;

  const body = (await response.json().catch(() => ({}))) as Envelope<T>;
  if (!response.ok || !body.success || body.data === undefined) {
    throw new IAMError(
      body.error?.message || `请求失败 (${response.status})`,
      body.error?.code || "REQUEST_FAILED",
      body.error?.details,
      response.status,
    );
  }
  return body.data;
}

// 原始响应 seam：CSV / 附件等成功体不是 Envelope 的请求（审计导出）走这里。
// 成功时把 Response 原样交给调用方（由它决定 blob 与文件名），
// 失败时仍按 Envelope 错误语义映射 IAMError —— 错误码不在导出路径上漂移。
export async function requestRawResponse(input: EnvelopeRequestInput): Promise<Response> {
  const response = await sendEnvelopeRequest(input);
  if (response.ok) return response;

  const body = (await response.json().catch(() => ({}))) as Envelope<unknown>;
  throw new IAMError(
    body.error?.message || `请求失败 (${response.status})`,
    // OIDC userinfo can return a protocol error or an empty 401 body.
    // Preserve explicit Envelope semantics, but let a bare 401 trigger refresh.
    body.error?.code || (response.status === 401 ? "UNAUTHORIZED" : "REQUEST_FAILED"),
    body.error?.details,
    response.status,
  );
}

async function sendEnvelopeRequest(input: EnvelopeRequestInput): Promise<Response> {
  const headers = new Headers(input.headers);
  const init = input.init ?? {};
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  let response: Response;
  try {
    response = await fetch(input.url, { ...init, headers, credentials: input.credentials });
  } catch (cause) {
    // 网络层异常没有 HTTP status / Envelope；统一成“不可用”，不把浏览器原文带进 UI。
    throw new IAMError("网络请求失败，请稍后重试", "REQUEST_FAILED", { cause });
  }
  return response;
}
