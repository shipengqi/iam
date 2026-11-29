import { useState, type FormEvent } from "react";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";

export function ResetPasswordPage({ client, navigate }: PageProps) {
  const { t } = useI18n();
  const token = new URLSearchParams(window.location.search).get("token") || "";
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (password !== confirm) {
      setError(t("reset.mismatch"));
      return;
    }
    setBusy(true);
    setError("");
    try {
      await client.resetPassword(token, password);
      setDone(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("reset.failed"));
    } finally {
      setBusy(false);
    }
  }

  if (!token) {
    return (
      <section className="iam-card">
        <div className="iam-title">{t("reset.invalidTitle")}</div>
        <p className="iam-error">{t("reset.invalidDesc")}</p>
        <div className="iam-stack" style={{ marginTop: 20 }}>
          <button className="iam-button" type="button" onClick={() => navigate("forgot-password")}>{t("reset.requestNew")}</button>
        </div>
      </section>
    );
  }

  if (done) {
    return (
      <section className="iam-card">
        <div className="iam-title">{t("reset.doneTitle")}</div>
        <p className="iam-success">{t("reset.doneDesc")}</p>
        <div className="iam-stack" style={{ marginTop: 20 }}>
          <button className="iam-button" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
        </div>
      </section>
    );
  }

  return (
    <form className="iam-card" onSubmit={submit}>
      <div className="iam-title">{t("reset.title")}</div>
      <p className="iam-subtitle">{t("reset.subtitle")}</p>
      <div className="iam-stack">
        <label className="iam-label">{t("reset.password")}
          <input className="iam-input" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <label className="iam-label">{t("reset.confirm")}
          <input className="iam-input" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </label>
        {error && <div className="iam-error">{error}</div>}
        <button className="iam-button" type="submit" disabled={busy || !password || !confirm}>{busy ? t("reset.submitting") : t("reset.submit")}</button>
      </div>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
      </div>
    </form>
  );
}
