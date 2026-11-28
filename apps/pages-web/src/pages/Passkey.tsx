import { useEffect, useState, type FormEvent } from "react";
import { createPasskey, getPasskey, type WebAuthnCredentialInfo } from "@iam/sdk-js";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";

export function PasskeyPage({ client, navigate }: PageProps) {
  const { t } = useI18n();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [identifier, setIdentifier] = useState("");
  const [credentials, setCredentials] = useState<WebAuthnCredentialInfo[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (mode !== "register") return;
    client.webAuthnCredentials()
      .then((result) => setCredentials(result.credentials))
      .catch(() => setCredentials([]));
  }, [client, mode]);

  async function login(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const ceremony = await client.webAuthnLoginBegin(identifier.trim());
      const credential = await getPasskey(ceremony.options);
      await client.webAuthnLoginFinish(ceremony.session_id, credential);
      window.location.assign(await client.authorizeURL());
    } catch (err) {
      setError(err instanceof Error ? err.message : t("passkey.loginFailed"));
      setBusy(false);
    }
  }

  async function register() {
    setBusy(true);
    setError("");
    try {
      const ceremony = await client.webAuthnRegisterBegin();
      const credential = await createPasskey(ceremony.options);
      await client.webAuthnRegisterFinish(ceremony.session_id, credential);
      const result = await client.webAuthnCredentials();
      setCredentials(result.credentials);
      setBusy(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("passkey.registerFailed"));
      setBusy(false);
    }
  }

  async function remove(id: string) {
    setBusy(true);
    setError("");
    try {
      await client.webAuthnDeleteCredential(id);
      setCredentials(credentials.filter((item) => item.credential_id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("passkey.deleteFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="iam-card" onSubmit={mode === "login" ? login : undefined}>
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
            <button className="iam-button" type="button" disabled={busy} onClick={register}>
              {busy ? t("passkey.waiting") : t("passkey.add")}
            </button>
            {credentials.map((credential) => (
              <div key={credential.credential_id} className="iam-row">
                <span className="iam-subtitle">{credential.credential_id.slice(0, 16)}…</span>
                <button className="iam-link" type="button" disabled={busy} onClick={() => remove(credential.credential_id)}>
                  {t("passkey.remove")}
                </button>
              </div>
            ))}
            {credentials.length === 0 && <div className="iam-subtitle">{t("passkey.empty")}</div>}
          </div>
        )}
        {error && <div className="iam-error">{error}</div>}
        {mode === "login" && (
          <button className="iam-button" type="submit" disabled={busy || !identifier.trim()}>
            {busy ? t("passkey.waiting") : t("passkey.submit")}
          </button>
        )}
      </div>
      <div className="iam-links">
        <button
          className="iam-link"
          type="button"
          onClick={() => { setMode(mode === "login" ? "register" : "login"); setError(""); }}
        >
          {mode === "login" ? t("passkey.manage") : t("passkey.backToLogin")}
        </button>
        <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
      </div>
    </form>
  );
}
