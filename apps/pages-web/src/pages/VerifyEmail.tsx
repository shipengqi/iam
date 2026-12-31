import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { CaptchaModal } from "../components/CaptchaModal";
import { useCaptchaFlow } from "../components/use-captcha-flow";
import { useI18n } from "../i18n";
import { stripOneTimeToken } from "../page-navigation.ts";

/** 邮箱验证页：从链接读取 token 自动验证；失败时可输入邮箱重发。 */
export function VerifyEmailPage({ client, config, navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state } = useAuth();
  const imageEnabled = config?.auth.captcha_image_enabled === true;
  const [token] = useState(() => new URLSearchParams(window.location.search).get("token") || "");
  useEffect(stripOneTimeToken, []);
  const [identifier, setIdentifier] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const flow = useCaptchaFlow({
    imageEnabled,
    behaviorEnabled: config?.auth.captcha_behavior_enabled === true,
    highRisk: true,
    submit,
    buildIntent: (captcha) => ({
      kind: "resendVerification",
      identifier,
      ...(captcha ? { captcha } : {}),
    }),
  });

  useEffect(() => {
    if (!token) return;
    setSubmitted(true);
    void submit({ kind: "verifyEmail", token });
  }, [token, submit]);

  function handleResend(event: FormEvent) {
    event.preventDefault();
    setSubmitted(true);
    flow.submit();
  }

  function handleCaptchaConfirm(answer: CaptchaAnswer) {
    flow.confirm(answer);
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
