import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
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
      <section className="iam-card">
        <div className="iam-title">{t("forgot.sentTitle")}</div>
        <p className="iam-success">{t("forgot.sentDesc")}</p>
        <div className="iam-stack" style={{ marginTop: 20 }}>
          <button className="iam-button" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
        </div>
      </section>
    );
  }

  return (
    <form className="iam-card" onSubmit={handleSubmit}>
      <div className="iam-title">{t("forgot.title")}</div>
      <p className="iam-subtitle">{t("forgot.subtitle")}</p>
      <div className="iam-stack">
        <label className="iam-label">{t("common.identifier")}
          <input className="iam-input" value={identifier} onChange={(e) => setIdentifier(e.target.value)} placeholder={t("forgot.identifierPlaceholder")} />
        </label>
        <Captcha client={client} mode={mode} onChange={setCaptcha} refreshKey={captchaKey} />
        {state.error ? <div className="iam-error">{state.error.message}</div> : null}
        <button className="iam-button" type="submit" disabled={state.busy}>{state.busy ? t("forgot.submitting") : t("forgot.submit")}</button>
      </div>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
      </div>
    </form>
  );
}
