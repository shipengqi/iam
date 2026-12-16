import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";

export function PasskeyPage({ navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state, refreshCredentials, reset } = useAuth();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [identifier, setIdentifier] = useState("");

  useEffect(() => { reset(); }, [reset]);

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
    <Card.Form onSubmit={mode === "login" ? handleLogin : undefined}>
      <Card.Title>{t("passkey.title")}</Card.Title>
      <Card.Subtitle>
        {mode === "login" ? t("passkey.subtitleLogin") : t("passkey.subtitleRegister")}
      </Card.Subtitle>
      <Card.Stack>
        {mode === "login" ? (
          <Card.Field>{t("common.identifier")}
            <Card.Input
              value={identifier}
              onChange={(event) => setIdentifier(event.target.value)}
              placeholder={t("common.identifierPlaceholder")}
              autoComplete="username"
            />
          </Card.Field>
        ) : (
          <Card.Stack>
            <Card.Button type="button" disabled={state.busy} onClick={handleRegister}>
              {state.busy ? t("passkey.waiting") : t("passkey.add")}
            </Card.Button>
            {state.credentials.map((credential) => (
              <Card.Row key={credential.credential_id}>
                <Card.Subtitle>{credential.credential_id.slice(0, 16)}…</Card.Subtitle>
                <Card.Link type="button" disabled={state.busy} onClick={() => handleRemove(credential.credential_id)}>
                  {t("passkey.remove")}
                </Card.Link>
              </Card.Row>
            ))}
            {state.credentials.length === 0 ? <Card.Subtitle>{t("passkey.empty")}</Card.Subtitle> : null}
          </Card.Stack>
        )}
        {state.error ? (
          <Card.Error>
            {t(state.error.key)}
            {state.error.key === "passkey.credentialsFailed" ? (
              <> <Card.Link type="button" onClick={() => void refreshCredentials()}>{t("common.retry")}</Card.Link></>
            ) : null}
          </Card.Error>
        ) : null}
        {mode === "login" && (
          <Card.Button type="submit" disabled={state.busy || !identifier.trim()}>
            {state.busy ? t("passkey.waiting") : t("passkey.submit")}
          </Card.Button>
        )}
      </Card.Stack>
      <Card.Links>
        <Card.Link
          type="button"
          onClick={() => { reset(); setMode(mode === "login" ? "register" : "login"); }}
        >
          {mode === "login" ? t("passkey.manage") : t("passkey.backToLogin")}
        </Card.Link>
        <Card.Link type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Link>
      </Card.Links>
    </Card.Form>
  );
}
