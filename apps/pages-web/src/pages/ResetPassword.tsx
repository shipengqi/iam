import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";
import { stripOneTimeToken } from "../page-navigation.ts";

export function ResetPasswordPage({ navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state, reset } = useAuth();
  const [token] = useState(() => new URLSearchParams(window.location.search).get("token") || "");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");

  useEffect(() => { reset(); }, [reset]);
  useEffect(stripOneTimeToken, []);

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    void submit({ kind: "resetPassword", token, password, confirm });
  }

  if (!token) {
    return (
      <Card.Section>
        <Card.Title>{t("reset.invalidTitle")}</Card.Title>
        <Card.Error>{t("reset.invalidDesc")}</Card.Error>
        <Card.Stack style={{ marginTop: 20 }}>
          <Card.Button type="button" onClick={() => navigate("forgot-password")}>{t("reset.requestNew")}</Card.Button>
        </Card.Stack>
      </Card.Section>
    );
  }

  if (state.screen === "done") {
    return (
      <Card.Section>
        <Card.Title>{t("reset.doneTitle")}</Card.Title>
        <Card.Success>{t("reset.doneDesc")}</Card.Success>
        <Card.Stack style={{ marginTop: 20 }}>
          <Card.Button type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Button>
        </Card.Stack>
      </Card.Section>
    );
  }

  return (
    <Card.Form onSubmit={handleSubmit}>
      <Card.Title>{t("reset.title")}</Card.Title>
      <Card.Subtitle>{t("reset.subtitle")}</Card.Subtitle>
      <Card.Stack>
        <Card.Field>{t("reset.password")}
          <Card.Input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </Card.Field>
        <Card.Field>{t("reset.confirm")}
          <Card.Input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </Card.Field>
        {state.error ? <Card.Error>{t(state.error.key)}</Card.Error> : null}
        <Card.Button type="submit" disabled={state.busy || !password || !confirm}>{state.busy ? t("reset.submitting") : t("reset.submit")}</Card.Button>
      </Card.Stack>
      <Card.Links>
        <Card.Link type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Link>
      </Card.Links>
    </Card.Form>
  );
}
