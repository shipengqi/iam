import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import type { PublicTenantConfig } from "@iam/sdk-js";
import type { PageProps } from "../types";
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
  const { submit, state, reset } = useAuth();
  const [phone, setPhone] = useState("");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [captcha, setCaptcha] = useState<CaptchaAnswer | null>(null);

  useEffect(() => { reset(); }, [reset]);

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    void submit({
      kind: "register",
      phone: phone || undefined,
      email: email || undefined,
      displayName: displayName || undefined,
      password,
      captcha: captcha ?? undefined,
    });
  }

  if (state.screen === "done") {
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
    <form className="iam-card" onSubmit={handleSubmit}>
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
        {state.error ? <div className="iam-error">{state.error.message}</div> : null}
        <button className="iam-button" type="submit" disabled={state.busy || !captcha}>{state.busy ? t("register.submitting") : t("register.submit")}</button>
      </div>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("register.hasAccount")}</button>
      </div>
    </form>
  );
}
