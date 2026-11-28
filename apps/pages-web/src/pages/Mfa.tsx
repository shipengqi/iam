import { useState, type FormEvent } from "react";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";

export function MfaPage({ client, navigate }: PageProps) {
  const { t } = useI18n();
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
      setError(err instanceof Error ? err.message : t("mfa.failed"));
      setBusy(false);
    }
  }

  return (
    <form className="iam-card" onSubmit={submit}>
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
        {error && <div className="iam-error">{error}</div>}
        <button className="iam-button" type="submit" disabled={busy || !code}>{busy ? t("mfa.submitting") : t("mfa.submit")}</button>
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
