// 托管登录页的受控运行配置。构建产物不绑定域名：nginx 在容器启动时从
// 环境变量生成同源 /config.json；URL 查询参数仍保留为单次登录的最高优先级。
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

/** 读取同源运行配置。缺失或格式错误时返回空对象，让调用方回退到既有默认值。 */
export async function loadPagesRuntimeConfig(
  fetchFn: typeof fetch = fetch,
): Promise<PagesRuntimeConfig> {
  return readRuntimeConfig<PagesRuntimeConfig>([
    ["tenantID", "tenantID"],
    ["issuer", "issuer"],
    ["clientID", "clientID"],
    ["baseURL", "baseURL"],
    ["redirectURI", "redirectURI"],
  ], fetchFn);
}
