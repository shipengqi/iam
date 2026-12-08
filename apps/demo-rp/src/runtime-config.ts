// 示例应用的运行配置：与其他前端一致，只读同源 /config.json，部署期注入。
// 认证地址绝不来自 URL query——否则任意链接都能把用户密码导向别处。

export interface DemoRuntimeConfig {
  tenantID: string;
  clientID: string;
  loginBase: string;
  authBase: string;
  redirectURI: string;
}

const CALLBACK_PATH = "/callback";

function text(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

export async function loadRuntimeConfig(): Promise<DemoRuntimeConfig> {
  let raw: Record<string, unknown> = {};
  try {
    const response = await fetch("/config.json", { cache: "no-store" });
    if (response.ok) {
      const body: unknown = await response.json();
      if (body && typeof body === "object") raw = body as Record<string, unknown>;
    }
  } catch {
    // 配置缺失时走下面的兜底，不阻断页面渲染。
  }
  const origin = window.location.origin;
  return {
    tenantID: text(raw.tenantID) || import.meta.env.VITE_IAM_TENANT || "t-bootstrap",
    clientID: text(raw.clientID) || import.meta.env.VITE_IAM_CLIENT_ID || "demo-rp",
    loginBase: text(raw.loginBase) || import.meta.env.VITE_IAM_LOGIN_BASE || "http://localhost:5173",
    authBase: text(raw.authBase) || import.meta.env.VITE_IAM_AUTH_BASE || "",
    redirectURI: text(raw.redirectURI) || origin + CALLBACK_PATH,
  };
}

export { CALLBACK_PATH };
