import { useEffect, useRef, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { CaptchaModal } from "../components/CaptchaModal";
import { useCaptchaFlow } from "../components/use-captcha-flow";
import { useI18n } from "../i18n";

export function ForgotPasswordPage({ client, config, navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state, reset } = useAuth();
  const imageEnabled = config?.auth.captcha_image_enabled === true;
  const [identifier, setIdentifier] = useState("");
  const flow = useCaptchaFlow({ imageEnabled });
  const submitting = useRef(false);

  useEffect(() => { reset(); }, [reset]);

  async function performSubmit(answer: CaptchaAnswer | undefined) {
    if (submitting.current) return;
    submitting.current = true;
    try {
      const result = await submit({
        kind: "forgotPassword",
        identifier,
        ...(answer ? { captcha: answer } : {}),
      });
      flow.apply(result);
    } finally {
      submitting.current = false;
    }
  }

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    void performSubmit(flow.answer);
  }

  function handleCaptchaConfirm(answer: CaptchaAnswer) {
    flow.confirm(answer);
    void performSubmit(answer);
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
    <>
      <Card.Form onSubmit={handleSubmit}>
        <Card.Title>{t("forgot.title")}</Card.Title>
        <Card.Subtitle>{t("forgot.subtitle")}</Card.Subtitle>
        <Card.Stack>
          <Card.Field>{t("common.identifier")}
            <Card.Input value={identifier} onChange={(e) => setIdentifier(e.target.value)} placeholder={t("forgot.identifierPlaceholder")} />
          </Card.Field>
          {flow.showImage ? (
            <Captcha client={client} kind="image" refreshKey={flow.refreshKey} onChange={flow.setAnswer} />
          ) : null}
          {flow.notice ? <Card.Notice>{flow.notice}</Card.Notice> : null}
          {state.error ? <Card.Error>{t(state.error.key)}</Card.Error> : null}
          <Card.Button type="submit" disabled={state.busy}>{state.busy ? t("forgot.submitting") : t("forgot.submit")}</Card.Button>
        </Card.Stack>
        <Card.Links>
          <Card.Link type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Link>
        </Card.Links>
      </Card.Form>
      <CaptchaModal
        client={client}
        open={flow.modalOpen}
        refreshKey={flow.refreshKey}
        onConfirm={handleCaptchaConfirm}
        onClose={flow.closeModal}
      />
    </>
  );
}
