import { useState, type FormEvent } from "react";
import type { PageProps } from "../types";

export function MfaPage({ client, navigate }: PageProps) {
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await client.verifyMfa(code, recovery);
      window.location.assign(await client.authorizeURL());
    } catch (err) {
      setError(err instanceof Error ? err.message : "验证失败");
      setBusy(false);
    }
  }

  return (
    <form className="iam-card" onSubmit={submit}>
      <div className="iam-title">两步验证</div>
      <p className="iam-subtitle">{recovery ? "输入一个恢复码。" : "输入验证器 App 中的 6 位动态码。"}</p>
      <div className="iam-stack">
        <label className="iam-label">{recovery ? "恢复码" : "动态码"}
          <input
            className="iam-input iam-code"
            inputMode={recovery ? "text" : "numeric"}
            maxLength={recovery ? 9 : 6}
            value={code}
            onChange={(e) => setCode(recovery ? e.target.value.toUpperCase() : e.target.value.replace(/\D/g, ""))}
            placeholder={recovery ? "XXXX-XXXX" : "000000"}
            style={{ letterSpacing: recovery ? 0 : "0.32em", textAlign: "center" }}
          />
        </label>
        {error && <div className="iam-error">{error}</div>}
        <button className="iam-button" type="submit" disabled={busy || !code}>{busy ? "正在验证…" : "验证并继续"}</button>
      </div>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => setRecovery(!recovery)}>
          {recovery ? "使用动态码" : "使用恢复码"}
        </button>
        <button className="iam-link" type="button" onClick={() => navigate("login")}>返回登录</button>
      </div>
    </form>
  );
}
