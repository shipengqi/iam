import { useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";
import { enrollmentViewOf } from "./mfa-enrollment-view.ts";

export function MfaPage({ navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state } = useAuth();
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(false);
  const enrollmentRequired = state.challenge?.purpose === "enroll";
  const enrollment = enrollmentViewOf(state.enrollment);

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    // 不读 challenge：token 由 module 从 state.challenge 取得。
    void submit({ kind: "mfa", code, recovery });
  }

  // 首登强制绑定 / 恢复码重绑：受限事务只能绑定新因子并用首码确认，
  // 不能把恢复码当成一次普通 MFA 验证来升级会话。
  if (enrollmentRequired) {
    return (
      <form className="iam-card" onSubmit={(event) => {
        event.preventDefault();
        void submit({ kind: "mfaConfirm", code });
      }}>
        <div className="iam-title">{t("mfa.enrollTitle")}</div>
        <p className="iam-subtitle">{t("mfa.enrollSubtitle")}</p>
        <div className="iam-stack">
          {!enrollment ? (
            <button className="iam-button" type="button" disabled={state.busy}
              onClick={() => { void submit({ kind: "mfaEnroll" }); }}>
              {state.busy ? t("mfa.submitting") : t("mfa.enrollBegin")}
            </button>
          ) : (
            <>
              <div className="iam-qr-block">
                {enrollment.qrDataURL ? (
                  <img className="iam-qr-code" src={enrollment.qrDataURL} alt={t("mfa.qrAlt")} />
                ) : null}
                <p className="iam-subtitle iam-qr-hint">{t("mfa.qrHint")}</p>
              </div>
              <div className="iam-label">{t("mfa.secret")}: <code className="iam-secret">{enrollment.secret}</code></div>
              {enrollment.recoveryCodes.length ? (
                <div className="iam-recovery">
                  <div className="iam-label">{t("mfa.recoveryCodes")}</div>
                  <div className="iam-recovery-codes">
                    {enrollment.recoveryCodes.map((item) => <code key={item}>{item}</code>)}
                  </div>
                </div>
              ) : null}
              <label className="iam-label">{t("mfa.code")}
                <input className="iam-input iam-code" inputMode="numeric" maxLength={6}
                  value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} placeholder="000000" />
              </label>
            </>
          )}
          {state.error ? <div className="iam-error">{state.error.message}</div> : null}
          {enrollment ? (
            <button className="iam-button" type="submit" disabled={state.busy || !code}>{t("mfa.confirm")}</button>
          ) : null}
        </div>
        <div className="iam-links">
          <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
        </div>
      </form>
    );
  }

  return (
    <form className="iam-card" onSubmit={handleSubmit}>
      <div className="iam-title">{t("mfa.title")}</div>
      <p className="iam-subtitle">{recovery ? t("mfa.subtitleRecovery") : t("mfa.subtitleCode")}</p>
      <div className="iam-stack">
        <label className="iam-label">{recovery ? t("mfa.recovery") : t("mfa.code")}
          <input
            className="iam-input iam-code"
            inputMode={recovery ? "text" : "numeric"}
            maxLength={recovery ? 9 : 6}
            value={code}
            onChange={(e) => setCode(recovery ? e.target.value.toUpperCase() : e.target.value.replace(/\D/g, ""))}
            placeholder={recovery ? "XXXX-XXXX" : "000000"}
            style={{ letterSpacing: recovery ? 0 : "0.32em", textAlign: "center" }}
          />
        </label>
        {state.error ? <div className="iam-error">{state.error.message}</div> : null}
        <button className="iam-button" type="submit" disabled={state.busy || !code}>{state.busy ? t("mfa.submitting") : t("mfa.submit")}</button>
      </div>
      <div className="iam-links">
        <button className="iam-link" type="button" onClick={() => setRecovery(!recovery)}>
          {recovery ? t("mfa.useCode") : t("mfa.useRecovery")}
        </button>
        <button className="iam-link" type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</button>
      </div>
    </form>
  );
}
