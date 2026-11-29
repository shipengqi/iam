import { useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";

export function MfaPage({ navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state } = useAuth();
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(false);

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    // 不读 challenge：token 由 module 从 state.challenge 取得。
    void submit({ kind: "mfa", code, recovery });
  }

  return (
    <form className="iam-card" onSubmit={handleSubmit}>
      <div className="iam-title">{t("mfa.title")}</div>
      <p className="iam-subtitle">{recovery ? t("mfa.subtitleRecovery") : t("mfa.subtitleCode")}</p>
      <div className="iam-stack">
        <label className="iam-label">{recovery ? t("mfa.recovery") : t("mfa.code")}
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
        {state.error ? <div className="iam-error">{state.error.message}</div> : null}
        <button className="iam-button" type="submit" disabled={state.busy || !code}>{state.busy ? t("mfa.submitting") : t("mfa.submit")}</button>
      </div>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => setRecovery(!recovery)}>
          {recovery ? t("mfa.useCode") : t("mfa.useRecovery")}
        </button>
        <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
      </div>
    </form>
  );
}
