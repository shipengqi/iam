// Envelope 请求 module：把 {success,data,error} 的解析、204 处理与错误语义
// 收进一个 deep implementation。两端（SDK 公共 API / console 管理面）共用它，
// 认证方式（Bearer / SSO Cookie）作为 adapter 注入 headers，不再各自复制样板。

export class IAMError extends Error {
  readonly code: string;
  readonly details?: unknown;

  // 显式字段赋值而非参数属性：Node 22 的 strip-only 类型剥离不支持 parameter properties，
  // 测试需直接 import 本模块运行 node --test。
  constructor(message: string, code: string, details?: unknown) {
    super(message);
    this.name = "IAMError";
    this.code = code;
    this.details = details;
  }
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
  const headers = new Headers(input.headers);
  const init = input.init ?? {};
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const response = await fetch(input.url, { ...init, headers, credentials: input.credentials });
  if (response.status === 204) return undefined as T;

  const body = (await response.json().catch(() => ({}))) as Envelope<T>;
  if (!response.ok || !body.success || body.data === undefined) {
    throw new IAMError(
      body.error?.message || `请求失败 (${response.status})`,
      body.error?.code || "REQUEST_FAILED",
      body.error?.details,
    );
  }
  return body.data;
}
