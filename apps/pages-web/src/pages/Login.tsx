// 登录页的行为适配：DOM、主题、文案、链接显隐全部由 @iam/ui 的 LoginFormView 提供。
// 这里把 useAuth / Captcha / 外部 IdP / LDAP / 服务条款同意接进共享视图。

import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  readIAMError,
  type ActiveTermView,
  type FederationProviderView,
  type PublicTenantConfig,
} from "@iam/sdk-js";
import { useAuth } from "@iam/sdk-react";
import { LoginFormView } from "@iam/ui/branding-view";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { Captcha, type CaptchaAnswer } from "../components/Captcha";
import { CaptchaModal } from "../components/CaptchaModal";
import { useCaptchaFlow } from "../components/use-captcha-flow";
import { useActiveTerms } from "../controllers/use-active-terms";
import { consumeFederationCallback, federationReturnURL } from "../federation-continuation.ts";
import { useI18n } from "../i18n";
import { zhCN, type MessageKey } from "../i18n/messages";

export function LoginPage({ client, brand, config, navigate, onTenantResolved }: PageProps) {
  const imageEnabled = config?.auth.captcha_image_enabled === true;
  const { t, locale } = useI18n();
  const { submit, state, reset, continueAuthorization } = useAuth();
  const sessionExpired = new URLSearchParams(window.location.search).get("session_expired") === "1";
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [providers, setProviders] = useState<FederationProviderView[]>([]);
  const terms = useActiveTerms(client);
  const [viewingTerm, setViewingTerm] = useState<ActiveTermView | null>(null);
  const [ldapProvider, setLdapProvider] = useState<FederationProviderView | null>(null);
  const [ldapUser, setLdapUser] = useState("");
  const [ldapPass, setLdapPass] = useState("");

  // 租户发现结果供重提复用：行为挑战确认后 hook 会用最新闭包重建 intent，
  // 但不能重复发现租户，故把解析结果留在 ref 里。
  const tenantIDRef = useRef<string | undefined>(undefined);
  const tenantConfigRef = useRef<PublicTenantConfig | null>(null);
  const flow = useCaptchaFlow({
    imageEnabled,
    behaviorEnabled: config?.auth.captcha_behavior_enabled === true,
    submit,
    buildIntent: (captcha) => ({
      kind: "login",
      identifier,
      password,
      captcha,
      sso: !!(tenantConfigRef.current ?? config)?.auth.sso_enabled,
      ...(tenantIDRef.current ? { tenantID: tenantIDRef.current } : {}),
      ...(terms.accepted.length > 0 ? { termsVersionIDs: terms.accepted } : {}),
    }),
  });
  const [discovering, setDiscovering] = useState(false);
  const [discoveryError, setDiscoveryError] = useState<string | undefined>(undefined);

  useEffect(() => { reset(); }, [reset]);

  // 外部 IdP 回调完成后由 auth-service 303 回 pages 登录页并带一次性标记；
  // 消费标记（同时从历史 URL 移除，避免刷新/后退重复触发）后按原握手参数
  // 继续 OIDC 授权。ref 防 StrictMode 双执行与并发重入。
  const resumedRef = useRef(false);
  useEffect(() => {
    if (resumedRef.current) return;
    const consumed = consumeFederationCallback(window.location.href, (url) => {
      window.history.replaceState(window.history.state, "", url);
    });
    if (!consumed) return;
    resumedRef.current = true;
    void continueAuthorization();
  }, [continueAuthorization]);

  useEffect(() => {
    let active = true;
    void client.listFederationProviders()
      .then((res) => { if (active) setProviders(res.providers ?? []); })
      .catch(() => { /* 无外部身份源时静默跳过 */ });
    return () => { active = false; };
  }, [client]);

  /** null 表示发现失败且已展示错误；undefined 表示无需发现。 */
  async function resolveTenant(): Promise<string | undefined | null> {
    if (!(onTenantResolved && identifier.includes("@"))) return undefined;
    setDiscovering(true);
    setDiscoveryError(undefined);
    try {
      const tenantID = await client.discoverTenant(identifier);
      tenantConfigRef.current = await client.forTenant(tenantID).getTenantConfig();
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

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (discovering || state.busy) return;
    tenantConfigRef.current = null;
    const tenantID = await resolveTenant();
    if (tenantID === null) return;
    tenantIDRef.current = tenantID;
    flow.submit();
  }

  function handleCaptchaConfirm(answer: CaptchaAnswer) {
    flow.confirm(answer);
  }

  function handleLdapSubmit(event: FormEvent) {
    event.preventDefault();
    if (!ldapProvider) return;
    void submit({
      kind: "ldapLogin",
      providerKey: ldapProvider.key,
      username: ldapUser,
      password: ldapPass,
      ...(tenantIDRef.current ? { tenantID: tenantIDRef.current } : {}),
    });
  }

  const needsTermsPrompt = state.error?.code === "TERMS_ACCEPTANCE_REQUIRED" && terms.terms.length > 0;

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

      {/* 条款展示与同意交互：租户存在生效条款或服务端返回 TERMS_ACCEPTANCE_REQUIRED 时展示 */}
      {(terms.terms.length > 0 && (needsTermsPrompt || terms.accepted.length > 0)) || terms.terms.some((item) => item.required) ? (
        <div style={{ marginTop: 12, padding: "10px 12px", borderRadius: 8, border: "1px solid var(--iam-line, #e2e8f0)" }}>
          {terms.terms.map((term) => (
            <label key={term.id} style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, marginBottom: 6 }}>
              <input
                type="checkbox"
                checked={terms.accepted.includes(term.id)}
                onChange={() => terms.toggle(term.id)}
              />
              <span>
                同意《
                <button
                  type="button"
                  style={{ background: "none", border: "none", padding: 0, textDecoration: "underline", cursor: "pointer", color: "inherit" }}
                  onClick={() => setViewingTerm(term)}
                >
                  {term.title} ({term.version})
                </button>
                》
              </span>
            </label>
          ))}
          {needsTermsPrompt ? (
            <Card.Button
              type="button"
              disabled={state.busy || terms.missingRequired}
              onClick={() => flow.submit()}
            >
              同意条款并继续登录
            </Card.Button>
          ) : null}
        </div>
      ) : null}

      {viewingTerm ? (
        <div style={{ marginTop: 10, padding: 12, borderRadius: 8, border: "1px solid var(--iam-line, #e2e8f0)", maxHeight: 220, overflowY: "auto" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
            <strong>{viewingTerm.title} ({viewingTerm.version})</strong>
            <button type="button" onClick={() => setViewingTerm(null)} style={{ background: "none", border: "none", cursor: "pointer" }}>✕</button>
          </div>
          <div style={{ fontSize: 12, whiteSpace: "pre-wrap", opacity: 0.85 }}>{viewingTerm.content}</div>
        </div>
      ) : null}

      {/* 外部 IdP 与 LDAP 登录入口 */}
      {providers.length > 0 ? (
        <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--iam-line, #e2e8f0)" }}>
          <div style={{ fontSize: 12, opacity: 0.7, marginBottom: 8 }}>其他登录方式</div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            {providers.map((provider) => (
              <Card.Button
                key={provider.key}
                type="button"
                onClick={() => {
                  if (provider.type === "ldap") {
                    setLdapProvider(provider);
                  } else {
                    const returnTo = federationReturnURL(window.location.href);
                    window.location.assign(client.federationLoginURL(provider.key, returnTo));
                  }
                }}
              >
                {provider.name || provider.key}
              </Card.Button>
            ))}
          </div>
          {ldapProvider ? (
            <form onSubmit={handleLdapSubmit} style={{ marginTop: 12 }}>
              <Card.Stack>
                <div style={{ fontSize: 13, fontWeight: 600 }}>企业目录登录 · {ldapProvider.name}</div>
                <Card.Field>目录账号
                  <Card.Input value={ldapUser} onChange={(e) => setLdapUser(e.target.value)} autoComplete="username" />
                </Card.Field>
                <Card.Field>目录密码
                  <Card.Input type="password" value={ldapPass} onChange={(e) => setLdapPass(e.target.value)} autoComplete="current-password" />
                </Card.Field>
                <div style={{ display: "flex", gap: 8 }}>
                  <Card.Button type="submit" disabled={state.busy || !ldapUser.trim() || !ldapPass}>
                    {state.busy ? "登录中…" : "使用目录账号登录"}
                  </Card.Button>
                  <Card.Button type="button" onClick={() => setLdapProvider(null)}>取消</Card.Button>
                </div>
              </Card.Stack>
            </form>
          ) : null}
        </div>
      ) : null}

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
