import { useState, type FormEvent } from "react";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";

export function ForgotPasswordPage({ client, config, navigate }: PageProps) {
  const mode = config?.auth.captcha_mode ?? "image";
  const [identifier, setIdentifier] = useState("");
  const [captcha, setCaptcha] = useState<CaptchaAnswer | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sent, setSent] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await client.forgotPassword(identifier);
      setSent(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "发送失败");
    } finally {
      setBusy(false);
    }
  }

  if (sent) {
    return (
      <section className="iam-card">
        <div className="iam-title">检查你的邮箱</div>
        <p className="iam-success">如果账号存在，重置链接已发送。链接将在 30 分钟后失效。</p>
        <div className="iam-stack" style={{ marginTop: 20 }}>
          <button className="iam-button" type="button" onClick={() => navigate("login")}>返回登录</button>
        </div>
      </section>
    );
  }

  return (
    <form className="iam-card" onSubmit={submit}>
      <div className="iam-title">重置密码</div>
      <p className="iam-subtitle">输入账号，我们会发送重置链接。</p>
      <div className="iam-stack">
        <label className="iam-label">账号
          <input className="iam-input" value={identifier} onChange={(e) => setIdentifier(e.target.value)} placeholder="手机号或邮箱" />
        </label>
        <Captcha client={client} mode={mode} onChange={setCaptcha} />
        {error && <div className="iam-error">{error}</div>}
        <button className="iam-button" type="submit" disabled={busy || !captcha}>{busy ? "正在发送…" : "发送重置链接"}</button>
      </div>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => navigate("login")}>返回登录</button>
      </div>
    </form>
  );
}
