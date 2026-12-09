import { useEffect, useRef, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { Card } from "@iam/ui/card-view";
import type { PublicTenantConfig } from "@iam/sdk-js";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { CaptchaModal } from "../components/CaptchaModal";
import { useCaptchaFlow } from "../components/use-captcha-flow";
import { useI18n } from "../i18n";

function passwordStrength(password: string, policy: PublicTenantConfig["password"] | undefined): number {
  if (!policy || !password) return 0;
  const checks = [
    password.length >= policy.min_length,
    password.length <= policy.max_length,
    !policy.require_upper || /[A-Z]/.test(password),
    !policy.require_lower || /[a-z]/.test(password),
    !policy.require_digit || /\d/.test(password),
    !policy.require_symbol || /[^A-Za-z0-9]/.test(password),
  ];
  return checks.filter(Boolean).length / checks.length;
}

export function RegisterPage({ client, config, navigate }: PageProps) {
  const { t } = useI18n();
  const { submit, state, reset } = useAuth();
  const imageEnabled = config?.auth.captcha_image_enabled === true;
  const flow = useCaptchaFlow({ imageEnabled });
  const [phone, setPhone] = useState("");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const submitting = useRef(false);

  useEffect(() => { reset(); }, [reset]);

  async function performSubmit(answer: CaptchaAnswer | undefined) {
    if (submitting.current) return;
    submitting.current = true;
    try {
      const result = await submit({
        kind: "register",
        phone: phone || undefined,
        email: email || undefined,
        displayName: displayName || undefined,
        password,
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

  if (state.screen === "done") {
    return (
      <Card.Section>
        <Card.Title>{t("register.doneTitle")}</Card.Title>
        <Card.Success>{t("register.doneDesc")}</Card.Success>
        <Card.Stack style={{ marginTop: 20 }}>
          <Card.Button type="button" onClick={() => navigate("login")}>{t("common.backToLogin")}</Card.Button>
        </Card.Stack>
      </Card.Section>
    );
  }

  const strength = passwordStrength(password, config?.password);

  return (
    <>
    <Card.Form onSubmit={handleSubmit}>
      <Card.Title>{t("register.title")}</Card.Title>
      <Card.Subtitle>{t("register.subtitle")}</Card.Subtitle>
      <Card.Stack>
        <Card.Field>{t("common.phone")}
          <Card.Input inputMode="tel" value={phone} onChange={(e) => setPhone(e.target.value)} placeholder={t("register.phonePlaceholder")} />
        </Card.Field>
        <Card.Field>{t("common.email")}
          <Card.Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder={t("common.optional")} />
        </Card.Field>
        <Card.Field>{t("common.name")}
          <Card.Input value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder={t("common.optional")} />
        </Card.Field>
        <Card.Field>{t("common.password")}
          <Card.Input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder={t("register.passwordPlaceholder")} />
        </Card.Field>
        <Card.Meter value={strength * 100} label={t("register.strength", { pct: Math.round(strength * 100) })} />
        {flow.showImage ? (
          <Captcha client={client} kind="image" refreshKey={flow.refreshKey} onChange={flow.setAnswer} />
        ) : null}
        {flow.notice ? <Card.Notice>{flow.notice}</Card.Notice> : null}
        {state.error ? <Card.Error>{t(state.error.key)}</Card.Error> : null}
        <Card.Button type="submit" disabled={state.busy}>{state.busy ? t("register.submitting") : t("register.submit")}</Card.Button>
      </Card.Stack>
      <Card.Links>
        <Card.Link type="button" onClick={() => navigate("login")}>{t("register.hasAccount")}</Card.Link>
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
