// 自助账号与安全中心（/account）：已授权应用管理（/api/v1/me/grants）、
// 自助改密、TOTP 状态/恢复码重生成/关闭、GDPR 个人数据导出与账号注销。

import { useEffect, useState, type FormEvent } from "react";
import {
  readIAMError,
  type DeletionRequestView,
  type MfaStatusView,
  type OAuthGrantView,
} from "@iam/sdk-js";
import { Card } from "@iam/ui/card-view";
import type { PageProps } from "../types";

export function AccountPage({ client, navigate }: PageProps) {
  const [grants, setGrants] = useState<OAuthGrantView[]>([]);
  const [mfaStatus, setMfaStatus] = useState<MfaStatusView | null>(null);
  const [deletion, setDeletion] = useState<DeletionRequestView | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [newRecoveryCodes, setNewRecoveryCodes] = useState<string[] | null>(null);
  const [deleteReason, setDeleteReason] = useState("");

  async function refresh() {
    setError(null);
    const [g, m, d] = await Promise.allSettled([
      client.listGrants(),
      client.getMfaStatus(),
      client.getDeletionStatus(),
    ]);
    if (g.status === "fulfilled") setGrants(g.value.grants ?? []);
    if (m.status === "fulfilled") setMfaStatus(m.value);
    if (d.status === "fulfilled") setDeletion(d.value);
  }

  useEffect(() => { void refresh(); }, [client]);

  async function runAction(fn: () => Promise<void>, successMessage: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn();
      setNotice(successMessage);
    } catch (err) {
      setError(readIAMError(err, "ACTION_FAILED", "操作失败，请确认当前已登录").message);
    } finally {
      setBusy(false);
    }
  }

  async function handleChangePassword(event: FormEvent) {
    event.preventDefault();
    if (!currentPassword || !newPassword) return;
    await runAction(async () => {
      await client.changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
    }, "密码已修改，其它设备的旧会话已失效。");
  }

  async function handleExport() {
    await runAction(async () => {
      const payload = await client.exportMyData();
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "iam-personal-data-export.json";
      a.click();
      URL.revokeObjectURL(url);
    }, "个人数据已导出。");
  }

  return (
    <Card.Section>
      <Card.Title>账号与隐私中心</Card.Title>
      <Card.Subtitle>管理已授权应用、登录密码、双因素认证及个人数据。</Card.Subtitle>
      {notice ? <Card.Success>{notice}</Card.Success> : null}
      {error ? <Card.Error>{error}</Card.Error> : null}

      <Card.Stack style={{ marginTop: 14 }}>
        {/* 1. 已授权应用 (/api/v1/me/grants) */}
        <section>
          <h3 style={{ margin: "0 0 8px", fontSize: 15 }}>已授权应用</h3>
          {grants.length === 0 ? (
            <p style={{ margin: 0, fontSize: 13, opacity: 0.7 }}>暂无已授权的第三方应用。</p>
          ) : (
            <Card.Stack>
              {grants.map((grant) => (
                <div
                  key={grant.id}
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
                    disabled={busy}
                    onClick={() => void runAction(async () => {
                      await client.revokeGrant(grant.id);
                      await refresh();
                    }, "已撤销应用授权。")}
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
            <Card.Button type="submit" disabled={busy || !currentPassword || !newPassword}>保存新密码</Card.Button>
          </Card.Stack>
        </form>

        {/* 3. 自助 TOTP 状态与恢复码管理 */}
        <section>
          <h3 style={{ margin: "12px 0 8px", fontSize: 15 }}>双因素认证 (TOTP)</h3>
          <p style={{ margin: "0 0 8px", fontSize: 13, opacity: 0.8 }}>
            状态：{mfaStatus?.totp_enabled ? `已启用（剩余恢复码 ${mfaStatus.recovery_codes_remaining} 个）` : "未启用"}
          </p>
          {mfaStatus?.totp_enabled ? (
            <Card.Stack>
              <Card.Field>当前 6 位动态验证码
                <Card.Input inputMode="numeric" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="123456" />
              </Card.Field>
              <div style={{ display: "flex", gap: 8 }}>
                <Card.Button
                  type="button"
                  disabled={busy || !mfaCode.trim()}
                  onClick={() => void runAction(async () => {
                    const res = await client.regenerateRecoveryCodes(mfaCode.trim());
                    setNewRecoveryCodes(res.recovery_codes);
                    setMfaCode("");
                    await refresh();
                  }, "已生成新的恢复码，旧恢复码已失效。")}
                >
                  重生成恢复码
                </Card.Button>
                <Card.Button
                  type="button"
                  disabled={busy || !mfaCode.trim()}
                  onClick={() => void runAction(async () => {
                    await client.disableMfa(mfaCode.trim());
                    setMfaCode("");
                    setNewRecoveryCodes(null);
                    await refresh();
                  }, "已关闭 TOTP 双因素认证。")}
                >
                  关闭 TOTP
                </Card.Button>
              </div>
              {newRecoveryCodes ? (
                <pre style={{ fontSize: 12, padding: 10, borderRadius: 8, background: "var(--iam-surface-muted, #f8fafc)", overflowX: "auto" }}>
                  {newRecoveryCodes.join("\n")}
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
            <Card.Button type="button" disabled={busy} onClick={() => void handleExport()}>
              导出我的个人数据 (JSON)
            </Card.Button>
            {deletion && deletion.status === "pending" ? (
              <div style={{ padding: 10, borderRadius: 8, border: "1px solid var(--iam-line, #e2e8f0)" }}>
                <div style={{ fontSize: 13, marginBottom: 8 }}>
                  账号已提交注销申请（计划清除时间：{deletion.purge_after || "冷却期后"}）。
                </div>
                <Card.Button
                  type="button"
                  disabled={busy}
                  onClick={() => void runAction(async () => {
                    await client.cancelAccountDeletion();
                    await refresh();
                  }, "已撤销账号注销申请。")}
                >
                  撤销注销申请
                </Card.Button>
              </div>
            ) : (
              <Card.Stack>
                <Card.Field>注销原因（可选）
                  <Card.Input value={deleteReason} onChange={(e) => setDeleteReason(e.target.value)} placeholder="不再使用该服务" />
                </Card.Field>
                <Card.Button
                  type="button"
                  disabled={busy}
                  onClick={() => void runAction(async () => {
                    await client.requestAccountDeletion(deleteReason.trim() || undefined);
                    setDeleteReason("");
                    await refresh();
                  }, "已提交账号注销申请，冷却期内可随时撤销。")}
                >
                  申请注销账号
                </Card.Button>
              </Card.Stack>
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
