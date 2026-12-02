// 管理控制台的受控运行配置。构建产物不绑定域名：nginx 在容器启动时从
// 环境变量生成同源 /config.json；本地开发/单元测试没有该文件时使用构建期默认值。
export interface ConsoleRuntimeConfig {
  loginBase?: string;
  authBase?: string;
  adminBase?: string;
  tenant?: string;
  clientID?: string;
  redirectURI?: string;
}

let cached: ConsoleRuntimeConfig = {};

function stringField(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

export function consoleRuntimeConfig(): ConsoleRuntimeConfig {
  return cached;
}

/** 在 React 挂载前加载一次；失败时保持空配置，回退 VITE_* 默认值。 */
export async function loadConsoleRuntimeConfig(fetchFn: typeof fetch = fetch): Promise<void> {
  try {
    const response = await fetchFn("/config.json", { cache: "no-store" });
    if (!response.ok) return;
    const body: unknown = await response.json();
    if (!body || typeof body !== "object") return;
    const raw = body as Record<string, unknown>;
    cached = {
      loginBase: stringField(raw.loginBase),
      authBase: stringField(raw.authBase),
      adminBase: stringField(raw.adminBase),
      tenant: stringField(raw.tenant),
      clientID: stringField(raw.clientID),
      redirectURI: stringField(raw.redirectURI),
    };
  } catch {
    cached = {};
  }
}
