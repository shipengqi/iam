// 自助账号与安全中心（/account）：薄 React 视图，
// 授权管理、改密、TOTP 与 GDPR 导出/注销逻辑全部收口在 controllers/account.ts。

import { useEffect, useMemo, useState, useSyncExternalStore, type FormEvent } from "react";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";
import { createAccountController, createBrowserDownload } from "../controllers/account";

export function AccountPage({ client, navigate }: PageProps) {
  const ctrl = useMemo(() => createAccountController(client, createBrowserDownload()), [client]);
  const state = useSyncExternalStore(ctrl.subscribe, () => ctrl.state, () => ctrl.state);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");

  useEffect(() => { void ctrl.refresh(); }, [ctrl]);

  async function handleChangePassword(event: FormEvent) {
    event.preventDefault();
    if (!currentPassword || !newPassword) return;
    if (await ctrl.changePassword(currentPassword, newPassword)) {
      setCurrentPassword("");
      setNewPassword("");
    }
  }

  return (
    <Card.Section>
      <Card.Title>账号与隐私中心</Card.Title>
      <Card.Subtitle>管理已授权应用、登录密码、双因素认证及个人数据。</Card.Subtitle>
      {state.notice ? <Card.Success>{state.notice}</Card.Success> : null}
      {state.error ? <Card.Error>{state.error}</Card.Error> : null}

      <Card.Stack style={{ marginTop: 14 }}>
        {/* 1. 已授权应用 (/api/v1/me/grants) */}
        <section>
          <h3 style={{ margin: "0 0 8px", fontSize: 15 }}>已授权应用</h3>
          {state.grants.length === 0 ? (
            <p style={{ margin: 0, fontSize: 13, opacity: 0.7 }}>暂无已授权的第三方应用。</p>
          ) : (
            <Card.Stack>
              {state.grants.map((grant) => (
                <div
                  key={grant.id || grant.client_id}
                  style={{
                    display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8,
                    padding: "8px 10px", border: "1px solid var(--iam-line, #e2e8f0)", borderRadius: 8,
                  }}
                >
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 14 }}>{grant.client_name || grant.client_id}</div>
                    <div style={{ fontSize: 12, opacity: 0.75 }}>{grant.scopes.join(", ")}</div>
                  </div>
                  <Card.Button
                    type="button"
                    disabled={state.busy}
                    onClick={() => void ctrl.revokeGrant(grant.client_id)}
                  >
                    撤销
                  </Card.Button>
                </div>
              ))}
            </Card.Stack>
          )}
        </section>

        {/* 2. 自助改密 */}
        <form onSubmit={(e) => void handleChangePassword(e)}>
          <h3 style={{ margin: "12px 0 8px", fontSize: 15 }}>修改密码</h3>
          <Card.Stack>
            <Card.Field>当前密码
              <Card.Input type="password" autoComplete="current-password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} />
            </Card.Field>
            <Card.Field>新密码
              <Card.Input type="password" autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
            </Card.Field>
            <Card.Button type="submit" disabled={state.busy || !currentPassword || !newPassword}>保存新密码</Card.Button>
          </Card.Stack>
        </form>

        {/* 3. 自助 TOTP 状态与恢复码管理 */}
        <section>
          <h3 style={{ margin: "12px 0 8px", fontSize: 15 }}>双因素认证 (TOTP)</h3>
          <p style={{ margin: "0 0 8px", fontSize: 13, opacity: 0.8 }}>
            状态：{state.mfaStatus?.totp_enabled ? `已启用（剩余恢复码 ${state.mfaStatus.recovery_codes_remaining} 个）` : "未启用"}
          </p>
          {state.mfaStatus?.totp_enabled ? (
            <Card.Stack>
              <Card.Field>当前 6 位动态验证码
                <Card.Input inputMode="numeric" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="123456" />
              </Card.Field>
              <div style={{ display: "flex", gap: 8 }}>
                <Card.Button
                  type="button"
                  disabled={state.busy || !mfaCode.trim()}
                  onClick={() => void ctrl.regenerateRecoveryCodes(mfaCode).then((ok) => { if (ok) setMfaCode(""); })}
                >
                  重生成恢复码
                </Card.Button>
                <Card.Button
                  type="button"
                  disabled={state.busy || !mfaCode.trim()}
                  onClick={() => void ctrl.disableMfa(mfaCode).then((ok) => { if (ok) setMfaCode(""); })}
                >
                  关闭 TOTP
                </Card.Button>
              </div>
              {state.newRecoveryCodes ? (
                <pre style={{ fontSize: 12, padding: 10, borderRadius: 8, background: "var(--iam-surface-muted, #f8fafc)", overflowX: "auto" }}>
                  {state.newRecoveryCodes.join("\n")}
                </pre>
              ) : null}
            </Card.Stack>
          ) : (
            <Card.Button type="button" onClick={() => navigate("mfa")}>前往绑定 TOTP</Card.Button>
          )}
        </section>

        {/* 4. GDPR 数据导出与账号注销 */}
        <section>
          <h3 style={{ margin: "12px 0 8px", fontSize: 15 }}>数据与隐私 (GDPR)</h3>
          <Card.Stack>
            <Card.Button type="button" disabled={state.busy} onClick={() => void ctrl.exportPersonalData("json")}>
              导出我的个人数据 (JSON)
            </Card.Button>
            {state.deletionRetainUntil ? (
              <div style={{ padding: 10, borderRadius: 8, border: "1px solid var(--iam-line, #e2e8f0)", fontSize: 13 }}>
                账号注销已登记，数据保留至：{state.deletionRetainUntil}。
              </div>
            ) : (
              <Card.Button type="button" disabled={state.busy} onClick={() => void ctrl.requestAccountDeletion()}>
                申请注销账号
              </Card.Button>
            )}
          </Card.Stack>
        </section>

        <Card.Links>
          <Card.Link onClick={() => navigate("passkey")}>管理 Passkey</Card.Link>
          <Card.Link onClick={() => navigate("login")}>返回登录</Card.Link>
        </Card.Links>
      </Card.Stack>
    </Card.Section>
  );
}
