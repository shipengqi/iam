// 登录页的行为适配：DOM、主题、文案、链接显隐全部由 @iam/ui 的 LoginFormView 提供。
// 这里只把 useAuth / Captcha / navigate 接进共享视图，不再维护第二套登录 UI。
// 图像验证码按公开配置内联渲染；行为验证码只在服务端返回 CAPTCHA_REQUIRED 时弹窗。

import { useEffect, useRef, useState, type FormEvent } from "react";
import { readIAMError } from "@iam/sdk-js";
import { useAuth } from "@iam/sdk-react";
import { LoginFormView } from "@iam/ui/branding-view";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { CaptchaModal } from "../components/CaptchaModal";
import { useCaptchaFlow } from "../components/use-captcha-flow";
import { useI18n } from "../i18n";
import { zhCN, type MessageKey } from "../i18n/messages";

export function LoginPage({ client, brand, config, navigate, onTenantResolved }: PageProps) {
  const imageEnabled = config?.auth.captcha_image_enabled === true;
  const { t, locale } = useI18n();
  const { submit, state, reset } = useAuth();
  const sessionExpired = new URLSearchParams(window.location.search).get("session_expired") === "1";
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const flow = useCaptchaFlow({ imageEnabled });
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
      if (result.status === "captcha-required" && result.kinds.includes("behavior")) {
        pendingTenant.current = tenantID;
      }
      flow.apply(result);
    } finally {
      submitting.current = false;
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const tenantID = await resolveTenant();
    if (tenantID === null) return;
    void performSubmit(flow.answer, tenantID);
  }

  function handleCaptchaConfirm(answer: CaptchaAnswer) {
    flow.confirm(answer);
    void performSubmit(answer, pendingTenant.current);
    pendingTenant.current = undefined;
  }

  return (
    <>
      <LoginFormView
        brand={brand}
        locale={locale}
        t={(key) => (key in zhCN ? t(key as MessageKey) : undefined)}
        runtime={{ allowRegister: config?.auth.allow_register !== false, captchaKind: flow.showImage ? "image" : undefined }}
        form={{
          identifier,
          password,
          onIdentifierChange: setIdentifier,
          onPasswordChange: setPassword,
          onSubmit: handleSubmit,
          busy: state.busy || discovering,
          notice: flow.notice ?? (sessionExpired ? t("login.sessionExpired") : undefined),
          error: discoveryError ?? (state.error ? t(state.error.key) : undefined),
        }}
        captcha={flow.showImage ? (
          <Captcha client={client} kind="image" refreshKey={flow.refreshKey} onChange={flow.setAnswer} />
        ) : undefined}
        onNavigate={navigate}
      />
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
