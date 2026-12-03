// 管理控制台的受控运行配置。构建产物不绑定域名：nginx 在容器启动时从
// 环境变量生成同源 /config.json；本地开发/单元测试没有该文件时使用构建期默认值。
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

export interface ConsoleRuntimeConfig {
  loginBase?: string;
  authBase?: string;
  adminBase?: string;
  tenant?: string;
  clientID?: string;
  redirectURI?: string;
}

let cached: ConsoleRuntimeConfig = {};

export function consoleRuntimeConfig(): ConsoleRuntimeConfig {
  return cached;
}

/** 在 React 挂载前加载一次；失败时保持空配置，回退 VITE_* 默认值。 */
export async function loadConsoleRuntimeConfig(fetchFn: typeof fetch = fetch): Promise<void> {
  cached = await readRuntimeConfig<ConsoleRuntimeConfig>([
    ["loginBase", "loginBase"],
    ["authBase", "authBase"],
    ["adminBase", "adminBase"],
    ["tenant", "tenant"],
    ["clientID", "clientID"],
    ["redirectURI", "redirectURI"],
  ], fetchFn);
}
