import { useState, type FormEvent } from "react";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";

export function LoginPage({ client, brand, config, navigate }: PageProps) {
  const mode = config?.auth.captcha_mode ?? "image";
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [captcha, setCaptcha] = useState<CaptchaAnswer | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      if (config?.auth.sso_enabled) {
        await client.ssoLogin({ identifier, password });
      } else {
        await client.login({ identifier, password, captcha: captcha ?? undefined });
      }
      window.location.assign(await client.authorizeURL());
    } catch (err) {
      setError(err instanceof Error ? err.message : "登录失败");
      setBusy(false);
    }
  }

  return (
    <form className="iam-card" onSubmit={submit}>
      <div className="iam-title">登录</div>
      <p className="iam-subtitle">使用手机号、邮箱或用户名继续。</p>
      <div className="iam-stack">
        <label className="iam-label">账号
          <input className="iam-input" autoComplete="username" value={identifier} onChange={(e) => setIdentifier(e.target.value)} placeholder="手机号 / 邮箱 / 用户名" />
        </label>
        <label className="iam-label">密码
          <input className="iam-input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="输入密码" />
        </label>
        <Captcha client={client} mode={mode} onChange={setCaptcha} />
        {error && <div className="iam-error">{error}</div>}
        <button className="iam-button" type="submit" disabled={busy}>{busy ? "正在登录…" : "登录"}</button>
      </div>
      <div className="iam-links">
        {brand.login?.showRegister !== false && config?.auth.allow_register !== false && (
          <button className="iam-link" type="button" onClick={() => navigate("register")}>注册账号</button>
        )}
        {brand.login?.showForgotPassword !== false && (
          <button className="iam-link" type="button" onClick={() => navigate("forgot-password")}>忘记密码</button>
        )}
      </div>
    </form>
  );
}
