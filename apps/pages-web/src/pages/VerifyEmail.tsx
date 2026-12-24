import { useEffect, useRef, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { createOneShotGate } from "../one-shot";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { CaptchaModal } from "../components/CaptchaModal";
import { useCaptchaFlow } from "../components/use-captcha-flow";
import { useI18n } from "../i18n";
import { stripOneTimeToken } from "../page-navigation.ts";

/** 邮箱验证页：从链接读取 token 自动验证；失败时可输入邮箱重发。 */
export function VerifyEmailPage({ client, config, navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state, reset } = useAuth();
  const imageEnabled = config?.auth.captcha_image_enabled === true;
  const [token] = useState(() => new URLSearchParams(window.location.search).get("token") || "");
  useEffect(stripOneTimeToken, []);
  const [identifier, setIdentifier] = useState("");
  const [submitted, setSubmitted] = useState(false);
  // 一次性 token 的提交闸门：StrictMode 重跑 effect 或 submit 换引用时不再重复提交。
  const gate = useRef(createOneShotGate());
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
    // 登录页因 EMAIL_VERIFICATION_REQUIRED 跳入时已发信并置 screen="sent"，保留已发送提示态；
    // 其余手工打开页面才清掉上一页残留的提交态，交给重发表单。
    if (!token) {
      if (state.screen !== "sent") reset();
      return;
    }
    // StrictMode 会重跑 effect，而 reset() 会把在途提交的 busy 清掉，一次性 token
    // 因此会被提交两次、第二次的「已消费」错误盖住成功态。闸门按 token 只放行一次。
    if (!gate.current.claim(token)) return;
    reset();
    setSubmitted(true);
    void submit({ kind: "verifyEmail", token });
  }, [token, reset, submit]);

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
