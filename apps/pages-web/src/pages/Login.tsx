// 登录页的行为适配：DOM、主题、文案、链接显隐全部由 @iam/ui 的 LoginFormView 提供。
// 这里只把 useAuth / Captcha / navigate 接进共享视图，不再维护第二套登录 UI。

import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@iam/sdk-react";
import { LoginFormView } from "@iam/ui/branding-view";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { useI18n } from "../i18n";
import { zhCN, type MessageKey } from "../i18n/messages";
import { loginErrorKey } from "../login-error.ts";

export function LoginPage({ client, brand, config, navigate }: PageProps) {
  const mode = config?.auth.captcha_mode ?? "image";
  const { t, locale } = useI18n();
  const { submit, state, reset } = useAuth();
  const sessionExpired = new URLSearchParams(window.location.search).get("session_expired") === "1";
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [captcha, setCaptcha] = useState<CaptchaAnswer | null>(null);

  useEffect(() => { reset(); }, [reset]);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void submit({
      kind: "login",
      identifier,
      password,
      captcha: captcha ?? undefined,
      sso: !!config?.auth.sso_enabled,
    });
  }

  return (
    <LoginFormView
      brand={brand}
      locale={locale}
      t={(key) => (key in zhCN ? t(key as MessageKey) : undefined)}
      runtime={{ allowRegister: config?.auth.allow_register !== false, captchaMode: mode }}
      form={{
        identifier,
        password,
        onIdentifierChange: setIdentifier,
        onPasswordChange: setPassword,
        onSubmit: handleSubmit,
        busy: state.busy,
        notice: sessionExpired ? t("login.sessionExpired") : undefined,
        error: state.error ? t(loginErrorKey(state.error.code)) : undefined,
      }}
      captcha={<Captcha client={client} mode={mode} onChange={setCaptcha} />}
      onNavigate={navigate}
    />
  );
}
