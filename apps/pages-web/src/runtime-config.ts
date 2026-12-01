// 托管登录页的受控运行配置。构建产物不绑定域名：nginx 在容器启动时从
// 环境变量生成同源 /config.json；URL 查询参数仍保留为单次登录的最高优先级。
export interface PagesRuntimeConfig {
  tenantID?: string;
  issuer?: string;
  clientID?: string;
  baseURL?: string;
  redirectURI?: string;
}

function stringField(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

/** 读取同源运行配置。缺失或格式错误时返回空对象，让调用方回退到既有默认值。 */
export async function loadPagesRuntimeConfig(
  fetchFn: typeof fetch = fetch,
): Promise<PagesRuntimeConfig> {
  try {
    const response = await fetchFn("/config.json", { cache: "no-store" });
    if (!response.ok) return {};
    const body: unknown = await response.json();
    if (!body || typeof body !== "object") return {};
    const raw = body as Record<string, unknown>;
    return {
      tenantID: stringField(raw.tenantID),
      issuer: stringField(raw.issuer),
      clientID: stringField(raw.clientID),
      baseURL: stringField(raw.baseURL),
      redirectURI: stringField(raw.redirectURI),
    };
  } catch {
    return {};
  }
}
