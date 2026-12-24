// OAuth2 授权同意页（/consent?tenant_id=...&token=...）：薄 React 视图，
// 状态机与 wire 交互完全收口在 controllers/consent.ts。

import { useEffect, useMemo, useSyncExternalStore } from "react";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { createConsentController, readConsentToken } from "../controllers/consent";

export function ConsentPage({ client, navigate }: PageProps) {
  const token = readConsentToken(window.location.search);
  const ctrl = useMemo(
    () => createConsentController(client, { assign: (url) => window.location.assign(url) }),
    [client],
  );
  const state = useSyncExternalStore(ctrl.subscribe, () => ctrl.state, () => ctrl.state);

  useEffect(() => {
    void ctrl.load(token);
  }, [ctrl, token]);

  if (state.loading) {
    return (
      <Card.Section>
        <Card.Title>授权确认</Card.Title>
        <Card.Subtitle>正在加载应用权限清单…</Card.Subtitle>
      </Card.Section>
    );
  }

  if (!state.challenge) {
    return (
      <Card.Section>
        <Card.Title>授权确认</Card.Title>
        {state.error ? <Card.Error>{state.error}</Card.Error> : null}
        <Card.Stack style={{ marginTop: 16 }}>
          <Card.Button type="button" onClick={() => navigate("login")}>返回登录</Card.Button>
        </Card.Stack>
      </Card.Section>
    );
  }

  return (
    <Card.Section>
      <Card.Title>授权确认</Card.Title>
      <Card.Subtitle>
        应用 <strong>{state.challenge.client_name || state.challenge.client_id}</strong> 请求访问以下权限：
      </Card.Subtitle>
      {state.error ? <Card.Error>{state.error}</Card.Error> : null}
      <Card.Stack style={{ marginTop: 12 }}>
        {state.challenge.scopes.map((scope) => {
          const required = scope.code === "openid";
          const checked = required || state.selected.includes(scope.code);
          return (
            <label
              key={scope.code}
              style={{
                display: "flex", alignItems: "flex-start", gap: 10, padding: "8px 10px",
                border: "1px solid var(--iam-line, #e2e8f0)", borderRadius: 8,
              }}
            >
              <input
                type="checkbox"
                checked={checked}
                disabled={required || state.busy}
                onChange={() => ctrl.toggleScope(scope.code)}
                style={{ marginTop: 3 }}
              />
              <span style={{ display: "grid", gap: 2 }}>
                <span style={{ fontWeight: 600 }}>
                  {scope.name || scope.code}
                  {scope.risk_level ? <span style={{ marginLeft: 8, fontSize: 12, opacity: 0.7 }}>[{scope.risk_level}]</span> : null}
                </span>
                {scope.description ? <span style={{ fontSize: 12, opacity: 0.75 }}>{scope.description}</span> : null}
              </span>
            </label>
          );
        })}
        <div style={{ display: "flex", gap: 10, marginTop: 8 }}>
          <Card.Button type="button" disabled={state.busy} onClick={() => void ctrl.decide(true)}>
            {state.busy ? "提交中…" : "同意授权"}
          </Card.Button>
          <Card.Button type="button" disabled={state.busy} onClick={() => void ctrl.decide(false)}>
            拒绝
          </Card.Button>
        </div>
      </Card.Stack>
    </Card.Section>
  );
}
