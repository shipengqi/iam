import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";

export function PasskeyPage({ navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state, refreshCredentials, reset } = useAuth();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [identifier, setIdentifier] = useState("");

  useEffect(() => {
    if (mode === "register") void refreshCredentials();
  }, [mode, refreshCredentials]);

  function handleLogin(event: FormEvent) {
    event.preventDefault();
    void submit({ kind: "passkeyLogin", identifier: identifier.trim() });
  }

  function handleRegister() {
    void submit({ kind: "passkeyRegister" });
  }

  function handleRemove(id: string) {
    void submit({ kind: "passkeyRemove", credentialID: id });
  }

  return (
    <form className="iam-card" onSubmit={mode === "login" ? handleLogin : undefined}>
      <div className="iam-title">{t("passkey.title")}</div>
      <p className="iam-subtitle">
        {mode === "login" ? t("passkey.subtitleLogin") : t("passkey.subtitleRegister")}
      </p>
      <div className="iam-stack">
        {mode === "login" ? (
          <label className="iam-label">{t("common.identifier")}
            <input
              className="iam-input"
              value={identifier}
              onChange={(event) => setIdentifier(event.target.value)}
              placeholder={t("common.identifierPlaceholder")}
              autoComplete="username"
            />
          </label>
        ) : (
          <div className="iam-stack">
            <button className="iam-button" type="button" disabled={state.busy} onClick={handleRegister}>
              {state.busy ? t("passkey.waiting") : t("passkey.add")}
            </button>
            {state.credentials.map((credential) => (
              <div key={credential.credential_id} className="iam-row">
                <span className="iam-subtitle">{credential.credential_id.slice(0, 16)}…</span>
                <button className="iam-link" type="button" disabled={state.busy} onClick={() => handleRemove(credential.credential_id)}>
                  {t("passkey.remove")}
                </button>
              </div>
            ))}
            {state.credentials.length === 0 ? <div className="iam-subtitle">{t("passkey.empty")}</div> : null}
          </div>
        )}
        {state.error ? <div className="iam-error">{state.error.message}</div> : null}
        {mode === "login" && (
          <button className="iam-button" type="submit" disabled={state.busy || !identifier.trim()}>
            {state.busy ? t("passkey.waiting") : t("passkey.submit")}
          </button>
        )}
      </div>
      <div className="iam-links">
        <button
          className="iam-link"
          type="button"
          onClick={() => { reset(); setMode(mode === "login" ? "register" : "login"); }}
        >
          {mode === "login" ? t("passkey.manage") : t("passkey.backToLogin")}
        </button>
        <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
      </div>
    </form>
  );
}
