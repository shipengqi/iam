import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { useI18n } from "../i18n";

export function ForgotPasswordPage({ client, config, navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state, reset } = useAuth();
  const mode = config?.auth.captcha_mode ?? "image";
  const [identifier, setIdentifier] = useState("");
  const [captcha, setCaptcha] = useState<CaptchaAnswer | null>(null);
  const [captchaKey, setCaptchaKey] = useState(0);

  useEffect(() => { reset(); }, [reset]);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    const result = await submit({
      kind: "forgotPassword",
      identifier,
      ...(captcha ? { captcha } : {}),
    });
    // 挑战是一次性的；失败或消费后必须换一张，避免用户重试已用过的答案。
    if (result.status === "failed") setCaptchaKey((key) => key + 1);
  }

  if (state.screen === "sent") {
    return (
      <Card.Section>
        <Card.Title>{t("forgot.sentTitle")}</Card.Title>
        <Card.Success>{t("forgot.sentDesc")}</Card.Success>
        <Card.Stack style={{ marginTop: 20 }}>
          <Card.Button type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Button>
        </Card.Stack>
      </Card.Section>
    );
  }

  return (
    <Card.Form onSubmit={handleSubmit}>
      <Card.Title>{t("forgot.title")}</Card.Title>
      <Card.Subtitle>{t("forgot.subtitle")}</Card.Subtitle>
      <Card.Stack>
        <Card.Field>{t("common.identifier")}
          <Card.Input value={identifier} onChange={(e) => setIdentifier(e.target.value)} placeholder={t("forgot.identifierPlaceholder")} />
        </Card.Field>
        <Captcha client={client} mode={mode} onChange={setCaptcha} refreshKey={captchaKey} />
        {state.error ? <Card.Error>{t(state.error.key)}</Card.Error> : null}
        <Card.Button type="submit" disabled={state.busy}>{state.busy ? t("forgot.submitting") : t("forgot.submit")}</Card.Button>
      </Card.Stack>
      <Card.Links>
        <Card.Link type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Link>
      </Card.Links>
    </Card.Form>
  );
}
