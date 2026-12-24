import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { Card } from "@iam/ui/card-view";
import type { ActiveTermView, PublicTenantConfig } from "@iam/sdk-js";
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
  const [phone, setPhone] = useState("");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [activeTerms, setActiveTerms] = useState<ActiveTermView[]>([]);
  const [acceptedTerms, setAcceptedTerms] = useState<string[]>([]);
  const flow = useCaptchaFlow({
    imageEnabled,
    behaviorEnabled: config?.auth.captcha_behavior_enabled === true,
    highRisk: true,
    submit,
    buildIntent: (captcha) => ({
      kind: "register",
      phone: phone || undefined,
      email: email || undefined,
      displayName: displayName || undefined,
      password,
      ...(acceptedTerms.length > 0 ? { termsVersionIDs: acceptedTerms } : {}),
      ...(captcha ? { captcha } : {}),
    }),
  });

  useEffect(() => { reset(); }, [reset]);

  useEffect(() => {
    let active = true;
    void client.getActiveTerms()
      .then((res) => { if (active) setActiveTerms(res.terms ?? []); })
      .catch(() => { /* 无条款时静默跳过 */ });
    return () => { active = false; };
  }, [client]);

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    flow.submit();
  }

  function handleCaptchaConfirm(answer: CaptchaAnswer) {
    flow.confirm(answer);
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
        {activeTerms.length > 0 ? (
          <div style={{ display: "grid", gap: 6 }}>
            {activeTerms.map((term) => (
              <label key={term.id} style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={acceptedTerms.includes(term.id)}
                  onChange={() => setAcceptedTerms((prev) => (prev.includes(term.id) ? prev.filter((id) => id !== term.id) : [...prev, term.id]))}
                />
                <span>同意《{term.title} ({term.version})》</span>
              </label>
            ))}
          </div>
        ) : null}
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
