import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";

export function ResetPasswordPage({ navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state, reset } = useAuth();
  const token = new URLSearchParams(window.location.search).get("token") || "";
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");

  useEffect(() => { reset(); }, [reset]);

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    void submit({ kind: "resetPassword", token, password, confirm });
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

  if (state.screen === "done") {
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
    <form className="iam-card" onSubmit={handleSubmit}>
      <div className="iam-title">{t("reset.title")}</div>
      <p className="iam-subtitle">{t("reset.subtitle")}</p>
      <div className="iam-stack">
        <label className="iam-label">{t("reset.password")}
          <input className="iam-input" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <label className="iam-label">{t("reset.confirm")}
          <input className="iam-input" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </label>
        {state.error ? <div className="iam-error">{state.error.message}</div> : null}
        <button className="iam-button" type="submit" disabled={state.busy || !password || !confirm}>{state.busy ? t("reset.submitting") : t("reset.submit")}</button>
      </div>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
      </div>
    </form>
  );
}
