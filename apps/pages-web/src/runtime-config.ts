// 托管登录页的受控运行配置。构建产物不绑定域名：nginx 在容器启动时从
// 环境变量生成同源 /config.json；本地开发用 VITE_IAM_* 兜底。
// 认证地址绝不来自 URL 查询参数：任意构造的链接都能用它劫持 identifier + password 的投递目标。
// BEGIN deploycontract-generated
// Shared reader generated from deploycontract's frontend config declaration.
// Both apps keep their own public API and field projection.
export type RuntimeFieldMap<T> = ReadonlyArray<readonly [keyof T, string]>;

export function stringField(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

/** Reads same-origin /config.json and projects declared JSON fields. */
export async function readRuntimeConfig<T extends object>(
  fields: RuntimeFieldMap<T>,
  fetchFn: typeof fetch = fetch,
): Promise<T> {
  try {
    const response = await fetchFn("/config.json", { cache: "no-store" });
    if (!response.ok) return {} as T;
    const body: unknown = await response.json();
    if (!body || typeof body !== "object") return {} as T;
    const raw = body as Record<string, unknown>;
    const out: Record<string, string | undefined> = {};
    for (const [target, source] of fields) {
      out[String(target)] = stringField(raw[source]);
    }
    return out as T;
  } catch {
    return {} as T;
  }
}
// END deploycontract-generated

export interface PagesRuntimeConfig {
  tenantID?: string;
  issuer?: string;
  clientID?: string;
  baseURL?: string;
  redirectURI?: string;
}

/** 读取同源运行配置；缺失或格式错误时回退到与 console-web 同名的 VITE_IAM_* 变量。 */
export async function loadPagesRuntimeConfig(
  fetchFn: typeof fetch = fetch,
  env: Record<string, string | undefined> = import.meta.env as Record<string, string | undefined>,
): Promise<PagesRuntimeConfig> {
  const config = await readRuntimeConfig<PagesRuntimeConfig>([
    ["tenantID", "tenantID"],
    ["issuer", "issuer"],
    ["clientID", "clientID"],
    ["baseURL", "baseURL"],
    ["redirectURI", "redirectURI"],
  ], fetchFn);
  const fromEnv = (key: string): string | undefined => {
    const value = env?.[key];
    return typeof value === "string" && value.trim() ? value.trim() : undefined;
  };
  return {
    tenantID: config.tenantID ?? fromEnv("VITE_IAM_TENANT"),
    issuer: config.issuer ?? fromEnv("VITE_IAM_ISSUER"),
    clientID: config.clientID ?? fromEnv("VITE_IAM_CLIENT_ID"),
    baseURL: config.baseURL ?? fromEnv("VITE_IAM_AUTH_BASE"),
    redirectURI: config.redirectURI ?? fromEnv("VITE_IAM_REDIRECT_URI"),
  };
}

/**
 * 客户端选项归并：只允许 tenant_id / client_id / redirect_uri 来自握手 query；
 * 认证地址只来自部署配置或 VITE_ 兜底，且 /config.json 优先。
 */
export function resolvePagesOptions(
  params: URLSearchParams,
  runtime: PagesRuntimeConfig,
  origin: string,
  discoveredTenantID?: string,
): Required<PagesRuntimeConfig> {
  const baseURL = runtime.baseURL ?? "";
  return {
    // 显式握手参数（console 登录链接）优先；域名发现只填充没有显式租户的托管入口。
    tenantID: params.get("tenant_id") || discoveredTenantID || runtime.tenantID || "t-bootstrap",
    baseURL,
    issuer: runtime.issuer || baseURL || origin,
    clientID: params.get("client_id") || runtime.clientID || "console",
    redirectURI: params.get("redirect_uri") || runtime.redirectURI || origin + "/",
  };
}
