// 共享测试 helper：用 stubbed fetch 构造真实 IAMClient，让 sdk-react 测试直接穿过
// 真实 URL、HTTP method、Envelope 与 challenge-normalizer，而不再 mock 18 方法 AuthOperations。

import { IAMClient } from "@iam/sdk-js";

export interface RecordedFetch {
  method: string;
  path: string;
  tenantID: string | null;
  body: Record<string, unknown> | string | undefined;
}

export type RouteHandler = (req: RecordedFetch) => Response | Promise<Response>;

export function jsonOK(data: unknown, status = 200): Response {
  return new Response(JSON.stringify({ success: true, data }), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export function jsonError(code: string, message: string, details?: unknown, status = 400): Response {
  return new Response(JSON.stringify({
    success: false,
    error: { code, message, ...(details !== undefined ? { details } : {}) },
  }), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export interface FetchClientHarness {
  client: IAMClient;
  calls: RecordedFetch[];
  on: (path: string, handler: RouteHandler) => void;
  restore: () => void;
}

export function createFetchClient(routes: Record<string, RouteHandler> = {}): FetchClientHarness {
  const prevFetch = globalThis.fetch;
  const calls: RecordedFetch[] = [];
  const handlers = new Map<string, RouteHandler>(Object.entries(routes));

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const raw = String(input);
    const parsed = new URL(raw, "https://id.test");
    const headers = new Headers(init?.headers);
    let body: Record<string, unknown> | string | undefined;
    if (typeof init?.body === "string") {
      try {
        body = JSON.parse(init.body) as Record<string, unknown>;
      } catch {
        body = init.body;
      }
    }
    const req: RecordedFetch = {
      method: (init?.method ?? "GET").toUpperCase(),
      path: parsed.pathname,
      tenantID: headers.get("x-tenant-id"),
      body,
    };
    calls.push(req);

    const exact = handlers.get(req.path);
    if (exact) return await exact(req);

    for (const [pattern, handler] of handlers.entries()) {
      if (pattern.endsWith("*") && req.path.startsWith(pattern.slice(0, -1))) {
        return await handler(req);
      }
    }

    // 默认成功响应，匹配真实 auth-service wire 形状
    if (req.path.endsWith("/oauth2/par")) {
      return new Response(JSON.stringify({
        request_uri: "urn:ietf:params:oauth:request_uri:test",
        expires_in: 60,
      }), { status: 201, headers: { "Content-Type": "application/json" } });
    }
    if (req.path === "/api/v1/auth/mfa/enroll") {
      return jsonOK({ secret: "JBSWY3DPEHPK3PXP", provision_uri: "otpauth://totp/IAM:alice?secret=JBSWY3DPEHPK3PXP" });
    }
    if (req.path === "/api/v1/webauthn/login/begin" || req.path === "/api/v1/webauthn/register/begin") {
      return jsonOK({ session_id: "wa_sess_1", options: { challenge: "ch_1" } });
    }
    if (req.path === "/api/v1/webauthn/credentials" && req.method === "GET") {
      return jsonOK({ credentials: [] });
    }
    return jsonOK({ ok: true });
  }) as typeof fetch;

  const client = new IAMClient({
    baseURL: "https://id.test",
    tenantID: "t1",
    clientID: "console",
    redirectURI: "https://app.test/cb",
  });

  return {
    client,
    calls,
    on(path: string, handler: RouteHandler): void {
      handlers.set(path, handler);
    },
    restore(): void {
      globalThis.fetch = prevFetch;
    },
  };
}
