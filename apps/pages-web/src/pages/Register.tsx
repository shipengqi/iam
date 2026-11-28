import { useState, type FormEvent } from "react";
import type { PageProps } from "../types";
import type { PublicTenantConfig } from "@iam/sdk-js";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { useI18n } from "../i18n";

function passwordStrength(password: string, policy: PublicTenantConfig["password"] | undefined): number {
  if (!policy || !password) return 0;
  const checks = [
    password.length >= policy.min_length,
    password.length <= policy.max_length,
    !policy.require_upper || /[A-Z]/.test(password),
    !policy.require_lower || /[a-z]/.test(password),
    !policy.require_digit || /\d/.test(password),
    !policy.require_symbol || /[^A-Za-z0-9]/.test(password),
  ];
  return checks.filter(Boolean).length / checks.length;
}

export function RegisterPage({ client, config, navigate }: PageProps) {
  const mode = config?.auth.captcha_mode ?? "image";
  const { t } = useI18n();
  const [phone, setPhone] = useState("");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [captcha, setCaptcha] = useState<CaptchaAnswer | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await client.register({
        phone: phone || undefined,
        email: email || undefined,
        display_name: displayName || undefined,
        password,
      });
      setDone(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("register.failed"));
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <section className="iam-card">
        <div className="iam-title">{t("register.doneTitle")}</div>
        <p className="iam-success">{t("register.doneDesc")}</p>
        <div className="iam-stack" style={{ marginTop: 20 }}>
          <button className="iam-button" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
        </div>
      </section>
    );
  }

  const strength = passwordStrength(password, config?.password);

  return (
    <form className="iam-card" onSubmit={submit}>
      <div className="iam-title">{t("register.title")}</div>
      <p className="iam-subtitle">{t("register.subtitle")}</p>
      <div className="iam-stack">
        <label className="iam-label">{t("common.phone")}
          <input className="iam-input" inputMode="tel" value={phone} onChange={(e) => setPhone(e.target.value)} placeholder={t("register.phonePlaceholder")} />
        </label>
        <label className="iam-label">{t("common.email")}
          <input className="iam-input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder={t("common.optional")} />
        </label>
        <label className="iam-label">{t("common.name")}
          <input className="iam-input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder={t("common.optional")} />
        </label>
        <label className="iam-label">{t("common.password")}
          <input className="iam-input" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder={t("register.passwordPlaceholder")} />
        </label>
        <div className="iam-meter" aria-label={t("register.strength", { pct: Math.round(strength * 100) })}>
          <div style={{ width: `${Math.round(strength * 100)}%` }} />
        </div>
        <Captcha client={client} mode={mode} onChange={setCaptcha} />
        {error && <div className="iam-error">{error}</div>}
        <button className="iam-button" type="submit" disabled={busy || !captcha}>{busy ? t("register.submitting") : t("register.submit")}</button>
      </div>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("register.hasAccount")}</button>
      </div>
    </form>
  );
}
