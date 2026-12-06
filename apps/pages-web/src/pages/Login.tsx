// 登录页的行为适配：DOM、主题、文案、链接显隐全部由 @iam/ui 的 LoginFormView 提供。
// 这里只把 useAuth / Captcha / navigate 接进共享视图，不再维护第二套登录 UI。

import { useEffect, useState, type FormEvent } from "react";
import { readIAMError } from "@iam/sdk-js";
import { useAuth } from "@iam/sdk-react";
import { LoginFormView } from "@iam/ui/branding-view";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { useI18n } from "../i18n";
import { zhCN, type MessageKey } from "../i18n/messages";

export function LoginPage({ client, brand, config, navigate, onTenantResolved }: PageProps) {
  const mode = config?.auth.captcha_mode ?? "image";
  const { t, locale } = useI18n();
  const { submit, state, reset } = useAuth();
  const sessionExpired = new URLSearchParams(window.location.search).get("session_expired") === "1";
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [captcha, setCaptcha] = useState<CaptchaAnswer | null>(null);
  const [discovering, setDiscovering] = useState(false);
  const [discoveryError, setDiscoveryError] = useState<string | undefined>(undefined);

  useEffect(() => { reset(); }, [reset]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    let tenantID: string | undefined;
    if (onTenantResolved && identifier.includes("@")) {
      setDiscovering(true);
      setDiscoveryError(undefined);
      try {
        tenantID = await client.discoverTenant(identifier);
        onTenantResolved(tenantID);
      } catch (error) {
        const view = readIAMError(error, "UNKNOWN", t("login.failed"));
        setDiscoveryError(
          view.code === "TENANT_NOT_FOUND"
            ? t("login.tenantNotFound")
            : view.code === "STATE_UNAVAILABLE"
              ? t("login.error.serviceUnavailable")
              : t("login.failed"),
        );
        setDiscovering(false);
        return;
      }
      setDiscovering(false);
    }
    void submit({
      kind: "login",
      identifier,
      password,
      captcha: captcha ?? undefined,
      sso: !!config?.auth.sso_enabled,
      ...(tenantID ? { tenantID } : {}),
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
        busy: state.busy || discovering,
        notice: sessionExpired ? t("login.sessionExpired") : undefined,
        error: discoveryError ?? (state.error ? t(state.error.key) : undefined),
      }}
      captcha={<Captcha client={client} mode={mode} onChange={setCaptcha} />}
      onNavigate={navigate}
    />
  );
}
