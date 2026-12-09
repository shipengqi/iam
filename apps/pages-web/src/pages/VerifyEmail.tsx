import { useEffect, useRef, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { CaptchaModal } from "../components/CaptchaModal";
import { useCaptchaFlow } from "../components/use-captcha-flow";
import { useI18n } from "../i18n";

/** 邮箱验证页：从链接读取 token 自动验证；失败时可输入邮箱重发。 */
export function VerifyEmailPage({ client, config, navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state, reset } = useAuth();
  const imageEnabled = config?.auth.captcha_image_enabled === true;
  const flow = useCaptchaFlow({ imageEnabled });
  const token = new URLSearchParams(window.location.search).get("token") || "";
  const [identifier, setIdentifier] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const submitting = useRef(false);

  useEffect(() => {
    reset();
    if (token) {
      setSubmitted(true);
      void submit({ kind: "verifyEmail", token });
    }
  }, [token, reset, submit]);

  async function performResend(answer: CaptchaAnswer | undefined) {
    if (submitting.current) return;
    submitting.current = true;
    setSubmitted(true);
    try {
      const result = await submit({
        kind: "resendVerification",
        identifier,
        ...(answer ? { captcha: answer } : {}),
      });
      flow.apply(result);
    } finally {
      submitting.current = false;
    }
  }

  function handleResend(event: FormEvent) {
    event.preventDefault();
    void performResend(flow.answer);
  }

  function handleCaptchaConfirm(answer: CaptchaAnswer) {
    flow.confirm(answer);
    void performResend(answer);
  }

  if (state.screen === "done") {
    return (
      <Card.Section>
        <Card.Title>{t("verify.successTitle")}</Card.Title>
        <Card.Success>{t("verify.successDesc")}</Card.Success>
        <Card.Stack style={{ marginTop: 20 }}>
          <Card.Button type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Button>
        </Card.Stack>
      </Card.Section>
    );
  }

  if (state.screen === "sent") {
    return (
      <Card.Section>
        <Card.Title>{t("verify.sentTitle")}</Card.Title>
        <Card.Success>{t("verify.sentDesc")}</Card.Success>
        <Card.Stack style={{ marginTop: 20 }}>
          <Card.Button type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Button>
        </Card.Stack>
      </Card.Section>
    );
  }

  const linkInvalid = !token && !submitted;
  return (
    <>
      <Card.Section>
        <Card.Title>{t("verify.title")}</Card.Title>
        {linkInvalid ? <Card.Subtitle>{t("verify.subtitle")}</Card.Subtitle> : null}
        <form onSubmit={handleResend} style={{ marginTop: 16 }}>
          <Card.Stack>
            <Card.Field>{t("common.identifier")}
              <Card.Input type="email" value={identifier} onChange={(e) => setIdentifier(e.target.value)} placeholder={t("verify.identifierPlaceholder")} />
            </Card.Field>
            {flow.showImage ? (
              <Captcha client={client} kind="image" refreshKey={flow.refreshKey} onChange={flow.setAnswer} />
            ) : null}
            {flow.notice ? <Card.Notice>{flow.notice}</Card.Notice> : null}
            {state.error ? <Card.Error>{t(state.error.key)}</Card.Error> : null}
            <Card.Button type="submit" disabled={state.busy || !identifier}>
              {state.busy ? t("verify.resending") : t("verify.resend")}
            </Card.Button>
          </Card.Stack>
        </form>
        <Card.Links>
          <Card.Link type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Link>
        </Card.Links>
      </Card.Section>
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
