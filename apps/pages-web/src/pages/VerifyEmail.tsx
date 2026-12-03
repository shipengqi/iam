import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";

/** 邮箱验证页：从链接读取 token 自动验证；失败时可输入邮箱重发。 */
export function VerifyEmailPage({ navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state, reset } = useAuth();
  const token = new URLSearchParams(window.location.search).get("token") || "";
  const [identifier, setIdentifier] = useState("");
  const [submitted, setSubmitted] = useState(false);

  useEffect(() => {
    reset();
    if (token) {
      setSubmitted(true);
      void submit({ kind: "verifyEmail", token });
    }
  }, [token, reset, submit]);

  function handleResend(event: FormEvent) {
    event.preventDefault();
    setSubmitted(true);
    void submit({ kind: "resendVerification", identifier });
  }

  if (state.screen === "done") {
    return (
      <section className="iam-card">
        <div className="iam-title">{t("verify.successTitle")}</div>
        <p className="iam-success">{t("verify.successDesc")}</p>
        <div className="iam-stack" style={{ marginTop: 20 }}>
          <button className="iam-button" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
        </div>
      </section>
    );
  }

  if (state.screen === "sent") {
    return (
      <section className="iam-card">
        <div className="iam-title">{t("verify.sentTitle")}</div>
        <p className="iam-success">{t("verify.sentDesc")}</p>
        <div className="iam-stack" style={{ marginTop: 20 }}>
          <button className="iam-button" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
        </div>
      </section>
    );
  }

  const linkInvalid = !token && !submitted;
  return (
    <section className="iam-card">
      <div className="iam-title">{t("verify.title")}</div>
      {linkInvalid ? <p className="iam-subtitle">{t("verify.subtitle")}</p> : null}
      {state.error ? <p className="iam-error">{state.error.message}</p> : null}
      <form className="iam-stack" onSubmit={handleResend} style={{ marginTop: 16 }}>
        <label className="iam-label">{t("common.identifier")}
          <input className="iam-input" type="email" value={identifier} onChange={(e) => setIdentifier(e.target.value)} placeholder={t("verify.identifierPlaceholder")} />
        </label>
        <button className="iam-button" type="submit" disabled={state.busy || !identifier}>
          {state.busy ? t("verify.resending") : t("verify.resend")}
        </button>
      </form>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
      </div>
    </section>
  );
}
