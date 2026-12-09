// 登录页的行为适配：DOM、主题、文案、链接显隐全部由 @iam/ui 的 LoginFormView 提供。
// 这里只把 useAuth / Captcha / navigate 接进共享视图，不再维护第二套登录 UI。
// behavior 验证码不进登录表单：点提交后按需弹 modal，完成验证再自动提交凭据。

import { useEffect, useRef, useState, type FormEvent } from "react";
import { readIAMError } from "@iam/sdk-js";
import { useAuth } from "@iam/sdk-react";
import { LoginFormView } from "@iam/ui/branding-view";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { CaptchaModal } from "../components/CaptchaModal";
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
  const [captchaKey, setCaptchaKey] = useState(0);
  const [captchaModalOpen, setCaptchaModalOpen] = useState(false);
  const [discovering, setDiscovering] = useState(false);
  const [discoveryError, setDiscoveryError] = useState<string | undefined>(undefined);
  const pendingTenant = useRef<string | undefined>(undefined);
  const submitting = useRef(false);

  useEffect(() => { reset(); }, [reset]);

  /** null 表示发现失败且已展示错误；undefined 表示无需发现。 */
  async function resolveTenant(): Promise<string | undefined | null> {
    if (!(onTenantResolved && identifier.includes("@"))) return undefined;
    setDiscovering(true);
    setDiscoveryError(undefined);
    try {
      const tenantID = await client.discoverTenant(identifier);
      onTenantResolved(tenantID);
      return tenantID;
    } catch (error) {
      const view = readIAMError(error, "UNKNOWN", t("login.failed"));
      setDiscoveryError(
        view.code === "TENANT_NOT_FOUND"
          ? t("login.tenantNotFound")
          : view.code === "STATE_UNAVAILABLE"
            ? t("login.error.serviceUnavailable")
            : t("login.failed"),
      );
      return null;
    } finally {
      setDiscovering(false);
    }
  }

  async function performSubmit(answer: CaptchaAnswer | undefined, tenantID?: string) {
    if (submitting.current) return;
    submitting.current = true;
    try {
      const result = await submit({
        kind: "login",
        identifier,
        password,
        captcha: answer,
        sso: !!config?.auth.sso_enabled,
        ...(tenantID ? { tenantID } : {}),
      });
      if (result.status === "failed") {
        // 挑战一次性消费；失败后必须换一张，否则重试必失败。
        setCaptcha(null);
        setCaptchaKey((key) => key + 1);
      }
    } finally {
      submitting.current = false;
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const tenantID = await resolveTenant();
    if (tenantID === null) return;
    if (mode === "behavior" && !captcha) {
      pendingTenant.current = tenantID;
      setCaptchaModalOpen(true);
      return;
    }
    void performSubmit(captcha ?? undefined, tenantID);
  }

  function handleCaptchaConfirm(answer: CaptchaAnswer) {
    setCaptcha(answer);
    setCaptchaModalOpen(false);
    void performSubmit(answer, pendingTenant.current);
    pendingTenant.current = undefined;
  }

  return (
    <>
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
        captcha={mode === "image" ? (
          <Captcha client={client} mode={mode} refreshKey={captchaKey} onChange={setCaptcha} />
        ) : undefined}
        onNavigate={navigate}
      />
      <CaptchaModal
        client={client}
        mode={mode}
        open={captchaModalOpen && mode === "behavior"}
        refreshKey={captchaKey}
        onConfirm={handleCaptchaConfirm}
        onClose={() => setCaptchaModalOpen(false)}
      />
    </>
  );
}
