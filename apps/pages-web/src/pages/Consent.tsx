// OAuth2 授权同意页（/consent?txn=...）：展示第三方应用请求的权限范围与风险等级，
// 允许用户勾选可选权限并提交同意或拒绝，再由服务端 redirect_url 回到授权回调。

import { useEffect, useState } from "react";
import { readIAMError, type ConsentChallengeView } from "@iam/sdk-js";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";

export function ConsentPage({ client, navigate }: PageProps) {
  const txn = new URLSearchParams(window.location.search).get("txn") || "";
  const [challenge, setChallenge] = useState<ConsentChallengeView | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [loading, setLoading] = useState(Boolean(txn));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!txn) {
      setError("缺少授权事务参数 txn");
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    void client.getConsentChallenge(txn)
      .then((res) => {
        if (!active) return;
        setChallenge(res);
        setSelected(res.scopes.map((s) => s.code));
      })
      .catch((err) => {
        if (!active) return;
        setError(readIAMError(err, "CONSENT_LOAD_FAILED", "无法加载授权详情，请重新发起登录").message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [client, txn]);

  function toggleScope(code: string) {
    if (code === "openid") return;
    setSelected((prev) => (prev.includes(code) ? prev.filter((item) => item !== code) : [...prev, code]));
  }

  async function decide(decision: "approve" | "deny") {
    if (!txn || busy) return;
    setBusy(true);
    setError(null);
    try {
      const res = await client.submitConsent({
        txn,
        decision,
        ...(decision === "approve" ? { approved_scopes: selected } : {}),
      });
      if (res.redirect_url) {
        window.location.assign(res.redirect_url);
      }
    } catch (err) {
      setError(readIAMError(err, "CONSENT_FAILED", "提交授权决定失败，请重试").message);
    } finally {
      setBusy(false);
    }
  }

  if (loading) {
    return (
      <Card.Section>
        <Card.Title>授权确认</Card.Title>
        <Card.Subtitle>正在加载应用权限清单…</Card.Subtitle>
      </Card.Section>
    );
  }

  if (!challenge) {
    return (
      <Card.Section>
        <Card.Title>授权确认</Card.Title>
        {error ? <Card.Error>{error}</Card.Error> : null}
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
        应用 <strong>{challenge.client_name || challenge.client_id}</strong> 请求访问以下权限：
      </Card.Subtitle>
      {error ? <Card.Error>{error}</Card.Error> : null}
      <Card.Stack style={{ marginTop: 12 }}>
        {challenge.scopes.map((scope) => {
          const required = scope.code === "openid";
          const checked = required || selected.includes(scope.code);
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
                disabled={required || busy}
                onChange={() => toggleScope(scope.code)}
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
          <Card.Button type="button" disabled={busy} onClick={() => void decide("approve")}>
            {busy ? "提交中…" : "同意授权"}
          </Card.Button>
          <Card.Button type="button" disabled={busy} onClick={() => void decide("deny")}>
            拒绝
          </Card.Button>
        </div>
      </Card.Stack>
    </Card.Section>
  );
}
