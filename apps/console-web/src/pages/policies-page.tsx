import { t } from "../i18n/index.ts";
// 租户策略配置
import { Callout, LoadingRows, PageHead, Panel, PendingButton, RefreshHint } from "../components";
import { useTenantPolicy } from "../use-tenant-policy.ts";
import {
  CAPTCHA_BEHAVIOR_OPTIONS, CAPTCHA_DIFFICULTY_OPTIONS, previewCustomClaims,
} from "../tenant-policy.ts";
import {
  MFA_FACTORS, type CaptchaBehaviorType, type CaptchaImageDifficulty,
  type MfaFactor, type TokenPolicyDraft,
} from "../tenant-config.ts";

export function PoliciesPage() {
  const { draft, loading, saving, error, updatePassword, updateAuth, updateLogin, updateAdvanced, reload, save } = useTenantPolicy();
  const numeric = (value: string) => (value === "" ? 0 : Number(value));
  const claimsPreview = previewCustomClaims(draft?.advanced.customClaimsJSON ?? "");
  // token 是 auth 段里的子对象：一次只改一项，另一项必须原样保留。
  const updateToken = (patch: Partial<TokenPolicyDraft>) => {
    if (!draft) return;
    updateAuth({ token: { ...draft.auth.token, ...patch } });
  };

  return (
    <>
      <PageHead
        title={t("nav.policies")}
        subtitle={t("policies.desc")}
        actions={<>
          <RefreshHint visible={loading} />
          <button className="btn" onClick={() => void reload()} disabled={loading}>{t("common.reload")}</button>
          <PendingButton className="btn primary" onClick={() => void save()} pending={saving} busyLabel={t("common.saving")} disabled={!draft || loading}>
            {t("policies.save")}
          </PendingButton>
        </>}
      />
      {loading ? <Panel><LoadingRows columns={3} /></Panel> : null}
      <Panel title={t("policies.password")} subtitle={t("policies.saveHint")}>
        <div className="panel-body">
          {error ? <p className="policy-error" role="alert">{error}</p> : null}
          {draft ? (
            <div className="form-grid">
              <label>
                <span>{t("policies.minLengthHint")}</span>
                <input type="number" aria-label={t("policies.minLength")} min={4} max={64} value={draft.password.minLength}
                  onChange={(event) => updatePassword({ minLength: numeric(event.target.value) })} />
              </label>
              <label>
                <span>{t("policies.maxLengthHint")}</span>
                <input type="number" aria-label={t("policies.maxLength")} min={4} max={256} value={draft.password.maxLength}
                  onChange={(event) => updatePassword({ maxLength: numeric(event.target.value) })} />
              </label>
              <div className="full policy-flags">
                <label><input type="checkbox" aria-label={t("policies.requireUpper")} checked={draft.password.requireUpper}
                  onChange={(event) => updatePassword({ requireUpper: event.target.checked })} /><span>{t("policies.requireUpper")}</span></label>
                <label><input type="checkbox" aria-label={t("policies.requireLower")} checked={draft.password.requireLower}
                  onChange={(event) => updatePassword({ requireLower: event.target.checked })} /><span>{t("policies.requireLower")}</span></label>
                <label><input type="checkbox" aria-label={t("policies.requireDigit")} checked={draft.password.requireDigit}
                  onChange={(event) => updatePassword({ requireDigit: event.target.checked })} /><span>{t("policies.requireDigit")}</span></label>
                <label><input type="checkbox" aria-label={t("policies.requireSymbol")} checked={draft.password.requireSymbol}
                  onChange={(event) => updatePassword({ requireSymbol: event.target.checked })} /><span>{t("policies.requireSymbol")}</span></label>
                <label><input type="checkbox" aria-label={t("policies.checkWeak")} checked={draft.password.checkLeaked}
                  onChange={(event) => updatePassword({ checkLeaked: event.target.checked })} /><span>{t("policies.checkWeak")}</span></label>
              </div>
              <label>
                <span>{t("policies.resetTokenTtlHint")}</span>
                <input type="number" aria-label={t("policies.resetTokenTtl")} min={5} max={1440}
                  value={draft.password.resetTokenTtlMinutes}
                  onChange={(event) => updatePassword({ resetTokenTtlMinutes: numeric(event.target.value) })} />
              </label>
              <label>
                <span>历史密码不可重用条数（0 表示关闭，0–24）</span>
                <input type="number" aria-label="History Count" min={0} max={24}
                  value={draft.password.historyCount ?? 5}
                  onChange={(event) => updatePassword({ historyCount: numeric(event.target.value) })} />
              </label>
            </div>
          ) : null}
        </div>
      </Panel>
      <Panel title={t("policies.loginProtection")} subtitle={t("policies.loginProtectionHint")}>
        <div className="panel-body">
          {draft ? (
            <div className="form-grid">
              <div className="full policy-group">
                <h4>{t("policies.captchaGroup")}</h4>
                <Callout tone="info" className="compact full">{t("policies.captchaHighRiskHint")}</Callout>
                <div className="form-grid">
                  <div className="full policy-group">
                    <h5>{t("policies.captchaImageGroup")}</h5>
                    <div className="policy-flags">
                      <label>
                        <input type="checkbox" aria-label={t("policies.captchaImageEnabled")} checked={draft.auth.captchaImageEnabled}
                          onChange={(event) => updateAuth({ captchaImageEnabled: event.target.checked })} />
                        <span>{t("policies.captchaImageEnabled")}</span>
                      </label>
                    </div>
                    <small className="small subtle">{t("policies.captchaImageEnabledHint")}</small>
                    {draft.auth.captchaImageEnabled ? (
                      <label>
                        <span>{t("policies.captchaImageDifficulty")}</span>
                        <small className="small subtle">{t("policies.captchaImageDifficultyHint")}</small>
                        <select aria-label={t("policies.captchaImageDifficulty")} value={draft.auth.captchaImageDifficulty}
                          onChange={(event) => updateAuth({ captchaImageDifficulty: event.target.value as CaptchaImageDifficulty })}>
                          {CAPTCHA_DIFFICULTY_OPTIONS.map((option) => (
                            <option key={option.value} value={option.value}>{t(option.labelKey)}</option>
                          ))}
                        </select>
                      </label>
                    ) : null}
                  </div>
                  <div className="full policy-group">
                    <h5>{t("policies.captchaBehaviorGroup")}</h5>
                    <div className="policy-flags">
                      <label>
                        <input type="checkbox" aria-label={t("policies.captchaBehaviorEnabled")} checked={draft.auth.captchaBehaviorEnabled}
                          onChange={(event) => updateAuth({ captchaBehaviorEnabled: event.target.checked })} />
                        <span>{t("policies.captchaBehaviorEnabled")}</span>
                      </label>
                    </div>
                    <small className="small subtle">{t("policies.captchaBehaviorEnabledHint")}</small>
                    {draft.auth.captchaBehaviorEnabled ? (
                      <>
                        <label>
                          <span>{t("policies.captchaBehaviorType")}</span>
                          <small className="small subtle">{t("policies.captchaBehaviorTypeHint")}</small>
                          <select aria-label={t("policies.captchaBehaviorType")} value={draft.auth.captchaBehaviorType}
                            onChange={(event) => updateAuth({ captchaBehaviorType: event.target.value as CaptchaBehaviorType })}>
                            {CAPTCHA_BEHAVIOR_OPTIONS.map((option) => (
                              <option key={option.value} value={option.value}>{t(option.labelKey)}</option>
                            ))}
                          </select>
                        </label>
                        <label>
                          <span>{t("policies.behaviorCaptchaAfter")}</span>
                          <small className="small subtle">{t("policies.behaviorCaptchaAfterHint")}</small>
                          <input type="number" aria-label={t("policies.behaviorCaptchaAfter")} min={0} max={20}
                            value={draft.login.behaviorCaptchaAfter}
                            onChange={(event) => updateLogin({ behaviorCaptchaAfter: numeric(event.target.value) })} />
                        </label>
                      </>
                    ) : null}
                  </div>
                  <label>
                    <span>{t("policies.captchaTtl")}</span>
                    <small className="small subtle">{t("policies.captchaTtlHint")}</small>
                    <input type="number" aria-label={t("policies.captchaTtl")} min={60} max={600}
                      value={draft.auth.captchaTtlSeconds}
                      onChange={(event) => updateAuth({ captchaTtlSeconds: numeric(event.target.value) })} />
                  </label>
                </div>
              </div>

              <div className="full policy-group">
                <h4>{t("policies.mfaGroup")}</h4>
                <Callout tone="warning" className="compact">{t("policies.allowedMfaMethodsHint")}</Callout>
                <div className="policy-flags">
                  <label><input type="checkbox" aria-label={t("policies.requireMfa")} checked={draft.auth.requireMfa}
                    onChange={(event) => updateAuth({ requireMfa: event.target.checked })} /><span>{t("policies.requireMfa")}</span></label>
                  <label><input type="checkbox" aria-label={t("policies.requireVerifiedEmail")} checked={draft.auth.requireVerifiedEmail}
                    onChange={(event) => updateAuth({ requireVerifiedEmail: event.target.checked })} /><span>{t("policies.requireVerifiedEmail")}</span></label>
                  {MFA_FACTORS.map((factor) => (
                    <label key={factor}>
                      <input
                        type="checkbox"
                        aria-label={t(`policies.mfaFactor.${factor}`)}
                        checked={draft.auth.allowedMfaMethods.includes(factor)}
                        onChange={(event) => {
                          const next = event.target.checked
                            ? [...draft.auth.allowedMfaMethods, factor]
                            : draft.auth.allowedMfaMethods.filter((item) => item !== factor);
                          updateAuth({ allowedMfaMethods: next.filter((item): item is MfaFactor => MFA_FACTORS.includes(item)) });
                        }}
                      />
                      <span>{t(`policies.mfaFactor.${factor}`)}</span>
                    </label>
                  ))}
                </div>
              </div>

              <div className="full policy-group">
                <h4>{t("policies.failureProtection")}</h4>
                <div className="form-grid">
                  <label>
                    <span>{t("policies.maxFailuresHint")}</span>
                    <input type="number" aria-label={t("policies.maxFailures")} min={1} max={50}
                      value={draft.login.maxFailures}
                      onChange={(event) => updateLogin({ maxFailures: numeric(event.target.value) })} />
                  </label>
                  <label>
                    <span>{t("policies.lockMinutesHint")}</span>
                    <input type="number" aria-label={t("policies.lockMinutes")} min={1} max={1440}
                      value={draft.login.lockMinutes}
                      onChange={(event) => updateLogin({ lockMinutes: numeric(event.target.value) })} />
                  </label>
                  <label>
                    <span>{t("policies.backoffFactorHint")}</span>
                    <input type="number" aria-label={t("policies.backoffFactor")} min={1} max={10}
                      value={draft.login.backoffFactor}
                      onChange={(event) => updateLogin({ backoffFactor: numeric(event.target.value) })} />
                  </label>
                </div>
              </div>

              <div className="full policy-group">
                <h4>{t("policies.mfaChallenge")}</h4>
                <div className="form-grid">
                  <label>
                    <span>{t("policies.mfaChallengeTtlHint")}</span>
                    <input type="number" aria-label={t("policies.mfaChallengeTtl")} min={60} max={1800}
                      value={draft.login.mfaChallengeTtlSeconds}
                      onChange={(event) => updateLogin({ mfaChallengeTtlSeconds: numeric(event.target.value) })} />
                  </label>
                  <label>
                    <span>{t("policies.mfaChallengeMaxAttemptsHint")}</span>
                    <input type="number" aria-label={t("policies.mfaChallengeMaxAttempts")} min={1} max={10}
                      value={draft.login.mfaChallengeMaxAttempts}
                      onChange={(event) => updateLogin({ mfaChallengeMaxAttempts: numeric(event.target.value) })} />
                  </label>
                </div>
              </div>
            </div>
          ) : null}
        </div>
      </Panel>
      <Panel title={t("policies.identitySession")} subtitle={t("policies.identitySessionHint")}>
        <div className="panel-body">
          {draft ? (
            <div className="form-grid">
              <label>
                <span>{t("policies.ssoSessionTtlHint")}</span>
                <input type="number" aria-label={t("policies.ssoSessionTtl")} min={300} max={604800}
                  value={draft.auth.ssoSessionTtl}
                  onChange={(event) => updateAuth({ ssoSessionTtl: numeric(event.target.value) })} />
              </label>
              <label>
                <span>最大并发会话数（0 表示不限，0–100）</span>
                <input type="number" aria-label="Max Sessions" min={0} max={100}
                  value={draft.login.maxSessions ?? 0}
                  onChange={(event) => updateLogin({ maxSessions: numeric(event.target.value) })} />
              </label>
              <label>
                <span>会话空闲超时（分钟，0 表示不限）</span>
                <input type="number" aria-label="Idle Timeout Minutes" min={0} max={10080}
                  value={draft.login.idleTimeoutMinutes ?? 0}
                  onChange={(event) => updateLogin({ idleTimeoutMinutes: numeric(event.target.value) })} />
              </label>
              <label>
                <span>会话绝对超时（分钟，0 表示不限）</span>
                <input type="number" aria-label="Absolute Timeout Minutes" min={0} max={43200}
                  value={draft.login.absoluteTimeoutMinutes ?? 0}
                  onChange={(event) => updateLogin({ absoluteTimeoutMinutes: numeric(event.target.value) })} />
              </label>
              <div className="full policy-flags">
                <label><input type="checkbox" aria-label={t("policies.ssoEnabled")} checked={draft.auth.ssoEnabled}
                  onChange={(event) => updateAuth({ ssoEnabled: event.target.checked })} /><span>{t("policies.ssoEnabled")}</span></label>
                <label><input type="checkbox" aria-label={t("policies.allowRegister")} checked={draft.auth.allowRegister}
                  onChange={(event) => updateAuth({ allowRegister: event.target.checked })} /><span>{t("policies.allowRegister")}</span></label>
                <label><input type="checkbox" aria-label="Consent Required" checked={draft.auth.consentRequired ?? false}
                  onChange={(event) => updateAuth({ consentRequired: event.target.checked })} /><span>跨应用授权需展示同意页 (consent_required)</span></label>
                <label><input type="checkbox" aria-label="Require PAR" checked={draft.auth.requirePar ?? true}
                  onChange={(event) => updateAuth({ requirePar: event.target.checked })} /><span>强制推送授权请求 PAR (FAPI 2.0)</span></label>
              </div>
              <p className="full small subtle">{t("policies.passwordGrantReserved")}</p>
            </div>
          ) : null}
        </div>
      </Panel>
      <Panel title={t("policies.credentials")} subtitle={t("policies.credentialsHint")}>
        <div className="panel-body">
          {draft ? (
            <div className="form-grid">
              <label>
                <span>{t("policies.accessTtlHint")}</span>
                <input type="number" aria-label={t("policies.accessTtl")} min={300} max={3600}
                  value={draft.auth.token.accessTtlSeconds}
                  onChange={(event) => updateToken({ accessTtlSeconds: numeric(event.target.value) })} />
              </label>
              <label>
                <span>{t("policies.refreshTtlHint")}</span>
                <input type="number" aria-label={t("policies.refreshTtl")} min={600} max={2592000}
                  value={draft.auth.token.refreshTtlSeconds}
                  onChange={(event) => updateToken({ refreshTtlSeconds: numeric(event.target.value) })} />
              </label>
              <p className="full small subtle">{t("policies.tokenPolicyEffective")}</p>
            </div>
          ) : null}
        </div>
      </Panel>
      <Panel title={t("policies.advanced")} subtitle={t("policies.advancedHint")}>
        <div className="panel-body">
          {draft ? (
            // 默认收起：这两个字段在界面上没有任何可见效果，
            // 展开后先解释「谁读、何时生效」，避免变成无说明的调试框。
            <details className="advanced">
              <summary>{t("policies.advancedToggle")}</summary>
              <div className="advanced-body">
                <p className="advanced-intro small subtle">{t("policies.advancedIntro")}</p>
                <label>
                  <span>{t("policies.featuresTitle")}</span>
                  <small className="small subtle">{t("policies.featuresHint")}</small>
                  <textarea
                    aria-label={t("policies.features")}
                    rows={5}
                    value={draft.advanced.featuresJSON}
                    onChange={(event) => updateAdvanced({ featuresJSON: event.target.value })}
                  />
                  <small className="small subtle">{t("policies.featuresConsumer")}</small>
                </label>
                <label>
                  <span>{t("policies.customClaimsTitle")}</span>
                  <small className="small subtle">{t("policies.customClaimsHint")}</small>
                  <textarea
                    aria-label={t("policies.customClaims")}
                    rows={5}
                    value={draft.advanced.customClaimsJSON}
                    onChange={(event) => updateAdvanced({ customClaimsJSON: event.target.value })}
                  />
                  <small className="small subtle">{t("policies.customClaimsEffect")}</small>
                </label>
                {claimsPreview.kind === "ready" ? (
                  <div className="advanced-preview">
                    <span className="small subtle">{t("policies.customClaimsPreview")}</span>
                    <pre>{claimsPreview.json}</pre>
                  </div>
                ) : null}
                {claimsPreview.kind === "invalid" ? (
                  <p className="advanced-pending small subtle">{t("policies.customClaimsPending")}</p>
                ) : null}
              </div>
            </details>
          ) : null}
        </div>
      </Panel>
      <p className="hint">{t("policies.adminHint")}</p>
    </>
  );
}
