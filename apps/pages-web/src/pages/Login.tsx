import { useState, type FormEvent } from "react";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { useI18n } from "../i18n";

export function LoginPage({ client, brand, config, navigate }: PageProps) {
  const mode = config?.auth.captcha_mode ?? "image";
  const { t } = useI18n();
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
      setError(err instanceof Error ? err.message : t("login.failed"));
      setBusy(false);
    }
  }

  return (
    <form className="iam-card" onSubmit={submit}>
      <div className="iam-title">{t("login.title")}</div>
      <p className="iam-subtitle">{t("login.subtitle")}</p>
      <div className="iam-stack">
        <label className="iam-label">{t("common.identifier")}
          <input className="iam-input" autoComplete="username" value={identifier} onChange={(e) => setIdentifier(e.target.value)} placeholder={t("common.identifierPlaceholder")} />
        </label>
        <label className="iam-label">{t("common.password")}
          <input className="iam-input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder={t("common.passwordPlaceholder")} />
        </label>
        <Captcha client={client} mode={mode} onChange={setCaptcha} />
        {error && <div className="iam-error">{error}</div>}
        <button className="iam-button" type="submit" disabled={busy}>{busy ? t("login.submitting") : t("login.submit")}</button>
      </div>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => navigate("passkey")}>{t("login.passkey")}</button>
        {brand.login?.showRegister !== false && config?.auth.allow_register !== false && (
          <button className="iam-link" type="button" onClick={() => navigate("register")}>{t("login.register")}</button>
        )}
        {brand.login?.showForgotPassword !== false && (
          <button className="iam-link" type="button" onClick={() => navigate("forgot-password")}>{t("login.forgot")}</button>
        )}
      </div>
    </form>
  );
}
