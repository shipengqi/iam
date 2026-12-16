import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { useI18n } from "../i18n";
import { enrollmentViewOf } from "./mfa-enrollment-view.ts";

export function MfaPage({ navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state } = useAuth();
  const [code, setCode] = useState("");
  // 仅控制输入框形态：恢复码仍需原样提交，因子判定与恢复分支由服务端权威给出。
  const [recovery, setRecovery] = useState(false);
  const enrollmentRequired = state.challenge?.purpose === "enroll";
  const enrollment = useMemo(() => enrollmentViewOf(state.enrollment), [state.enrollment]);
  useEffect(() => { setCode(""); }, [recovery, enrollmentRequired]);

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    // 不读 challenge：token 由 module 从 state.challenge 取得。
    void submit({ kind: "mfa", code });
  }

  // 首登强制绑定 / 恢复码重绑：受限事务只能绑定新因子并用首码确认，
  // 不能把恢复码当成一次普通 MFA 验证来升级会话。
  if (enrollmentRequired) {
    return (
      <Card.Form onSubmit={(event) => {
        event.preventDefault();
        void submit({ kind: "mfaConfirm", code });
      }}>
        <Card.Title>{t("mfa.enrollTitle")}</Card.Title>
        <Card.Subtitle>{t("mfa.enrollSubtitle")}</Card.Subtitle>
        <Card.Stack>
          {!enrollment ? (
            <Card.Button type="button" disabled={state.busy}
              onClick={() => { void submit({ kind: "mfaEnroll" }); }}>
              {state.busy ? t("mfa.submitting") : t("mfa.enrollBegin")}
            </Card.Button>
          ) : (
            <>
              <div>
                {enrollment.qrDataURL ? (
                  <img src={enrollment.qrDataURL} alt={t("mfa.qrAlt")} />
                ) : null}
                <Card.Subtitle>{t("mfa.qrHint")}</Card.Subtitle>
              </div>
              <Card.Field>{t("mfa.secret")}: <Card.Code>{enrollment.secret}</Card.Code></Card.Field>
              {enrollment.recoveryCodes.length ? (
                <div>
                  <Card.Field>{t("mfa.recoveryCodes")}</Card.Field>
                  <div>
                    {enrollment.recoveryCodes.map((item) => <code key={item}>{item}</code>)}
                  </div>
                </div>
              ) : null}
              <Card.Field>{t("mfa.code")}
                <Card.Input tone="code" inputMode="numeric" maxLength={6}
                  value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} placeholder="000000" />
              </Card.Field>
            </>
          )}
          {state.error ? <Card.Error>{t(state.error.key)}</Card.Error> : null}
          {enrollment ? (
            <Card.Button type="submit" disabled={state.busy || !code}>{t("mfa.confirm")}</Card.Button>
          ) : null}
        </Card.Stack>
        <Card.Links>
          <Card.Link type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Link>
        </Card.Links>
      </Card.Form>
    );
  }

  return (
    <Card.Form onSubmit={handleSubmit}>
      <Card.Title>{t("mfa.title")}</Card.Title>
      <Card.Subtitle>{recovery ? t("mfa.subtitleRecovery") : t("mfa.subtitleCode")}</Card.Subtitle>
      <Card.Stack>
        <Card.Field>{recovery ? t("mfa.recovery") : t("mfa.code")}
          <Card.Input
            tone="code"
            inputMode={recovery ? "text" : "numeric"}
            maxLength={recovery ? 9 : 6}
            value={code}
            onChange={(e) => setCode(recovery ? e.target.value.toUpperCase() : e.target.value.replace(/\D/g, ""))}
            placeholder={recovery ? "XXXX-XXXX" : "000000"}
            style={{ letterSpacing: recovery ? 0 : "0.32em", textAlign: "center" }}
          />
        </Card.Field>
        {state.error ? <Card.Error>{t(state.error.key)}</Card.Error> : null}
        <Card.Button type="submit" disabled={state.busy || !code}>{state.busy ? t("mfa.submitting") : t("mfa.submit")}</Card.Button>
      </Card.Stack>
      <Card.Links>
        <Card.Link type="button" onClick={() => setRecovery(!recovery)}>
          {recovery ? t("mfa.useCode") : t("mfa.useRecovery")}
        </Card.Link>
        <Card.Link type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Link>
      </Card.Links>
    </Card.Form>
  );
}
