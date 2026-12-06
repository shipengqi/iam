import { t } from "../i18n/index.ts";
// 用户目录
import { useMemo, useState } from "react";
import { CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, ScopeRail, Status } from "../components";
import { useCollections, useConsole, useOrgDirectory } from "../store";
import { useWritePending } from "../write-pending.ts";
import { statusLabel } from "../status.ts";
import { formatInstant } from "../audit-time.ts";

export function UsersPage() {
  const { data, origins, scope, setScope, connected, addUser, toggleUserStatus, removeUser, resetPassword, forceLogout, unlockUser, resendUserEmailVerification, markUserEmailVerified } = useConsole();
  const { loading, errors, retry } = useCollections(["users", "orgs"]);
  const creatingPending = useWritePending("USER_CREATE");
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [confirm, setConfirm] = useState<"delete" | "forceLogout" | "disable" | "resetPassword" | "verify" | null>(null);
  const [form, setForm] = useState({ name: "", username: "", password: "", email: "", orgId: "" });
  const directory = useOrgDirectory();
  const nodes = directory.flatten();

  const filtered = useMemo(() => data.users.filter((user) => {
    const inScope = !scope || user.orgIds.includes(scope);
    const matchesSearch = !search || user.name.includes(search) || user.username.includes(search) || user.email.includes(search);
    const matchesStatus = status === "all" || user.status === status;
    return inScope && matchesSearch && matchesStatus;
  }), [data.users, scope, search, status]);
  const selected = data.users.find((user) => user.id === selectedId) || filtered[0] || null;
  const orgName = (id: string) => directory.name(id);

  return (
    <>
      <PageHead
        title={t("nav.users")}
        subtitle={t("users.desc")}
        origin={origins.users}
        actions={<><RefreshHint visible={loading} /><button className="btn primary" onClick={() => setCreating(true)}>{t("users.create")}</button></>}
      />
      <CollectionErrors errors={errors} retry={retry} />
      <div className="split">
        <ScopeRail title={t("common.scope")} nodes={nodes} selected={scope} onSelect={setScope} />
        <div className="split-main">
          <div className="toolbar">
            <input type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder={t("users.searchPlaceholder")} aria-label={t("users.searchAria")} />
            <div className="segmented" role="group" aria-label={t("users.statusFilter")}>
              {[
                ["all", t("common.all")],
                ["active", statusLabel("active")],
                ["disabled", statusLabel("disabled")],
              ].map(([value, label]) => (
                <button key={value} className={status === value ? "active" : ""} onClick={() => setStatus(value)}>{label}</button>
              ))}
            </div>
          </div>
          <p className="hint main-hint">{t("users.scopeHint")}</p>
          {loading ? <LoadingRows columns={4} /> : null}
          {!loading && filtered.length ? (
            <>
              <div className="row c4 head"><span>{t("users.name")}</span><span>{t("common.status")}</span><span>{t("nav.orgs")}</span><span className="right">{t("users.lastLogin")}</span></div>
              {filtered.map((user) => (
                <div
                  key={user.id}
                  className={`row c4 clickable ${selected?.id === user.id ? "selected" : ""}`}
                  onClick={() => setSelectedId(user.id)}
                  onKeyDown={(event) => { if (event.key === "Enter") setSelectedId(user.id); }}
                  role="button"
                  tabIndex={0}
                >
                  <span>{user.name} <span className="mono small">{user.id}</span></span>
                  <span><Status value={user.status} />{user.lockedUntil ? <span className="small"> · {t("users.lockedUntil")} {formatInstant(user.lockedUntil)}</span> : null}</span>
                  <span className="subtle">{user.orgIds.map(orgName).join(" / ") || "—"}</span>
                  <span className="mono small right">{user.lastLogin ?? "—"}</span>
                </div>
              ))}
            </>
          ) : null}
          {!loading && !filtered.length ? (
            <EmptyState title={t("users.noMatch")} description={t("users.noMatchDesc")} />
          ) : null}
        </div>
      </div>

      {selected ? (
        <Panel className="user-detail" title={`${selected.name} · 用户详情`} subtitle={t("users.detailHint")}>
          <div className="panel-body two-col">
            <div className="field-stack">
              <div className="field-row"><span>{t("users.phone")}</span><span className="mono">{selected.phone || "—"}</span></div>
              <div className="field-row"><span>{t("users.email")}</span><span>{selected.email || "—"}</span></div>
              <div className="field-row"><span>{t("users.emailVerification")}</span><span>{selected.emailVerifiedAt === undefined ? "—" : selected.emailVerifiedAt ? t("users.emailVerified") : t("users.emailUnverified")}</span></div>
              <div className="field-row"><span>{t("nav.orgs")}</span><span>{selected.orgIds.map(orgName).join(" / ") || "—"}</span></div>
            </div>
            <div className="field-stack">
              <div className="field-row"><span>{t("nav.roles")}</span><span>{selected.roles.join("、") || t("users.unassigned")}</span></div>
              <div className="field-row"><span>{t("users.lockedUntil")}</span><span>{selected.lockedUntil === undefined ? "—" : selected.lockedUntil ? formatInstant(selected.lockedUntil) : t("users.unlocked")}</span></div>
              <div className="field-row"><span>{t("users.sessions")}</span><span className="mono">{selected.sessions ?? "—"}</span></div>
              <div className="field-row"><span>MFA</span><span>{selected.mfa == null ? "—" : selected.mfa ? <><i className="status-dot ok" />{t("common.enabled")}</> : t("users.mfaDisabled")}</span></div>
            </div>
          </div>
          <PendingRegion target={selected.id} className="panel-body" style={{ borderTop: "1px solid var(--iam-line)", display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className="btn" disabled={!selected.lockedUntil} onClick={() => void unlockUser(selected.id)}>{t("users.unlock")}</button>
            <button className="btn" onClick={() => setConfirm("resetPassword")}>{t("users.resetPassword")}</button>
            <button className="btn" onClick={() => setConfirm("forceLogout")}>{t("users.forceLogout")}</button>
            <button className="btn" disabled={selected.status !== "active" || !selected.email || selected.emailVerifiedAt !== null} onClick={() => void resendUserEmailVerification(selected.id)}>{t("users.resendVerification")}</button>
            <button className="btn" disabled={selected.status !== "active" || !selected.email || selected.emailVerifiedAt !== null} onClick={() => setConfirm("verify")}>{t("users.markVerified")}</button>
            <button className="btn" onClick={() => { if (selected.status === "active") setConfirm("disable"); else void toggleUserStatus(selected.id); }}>{selected.status === "active" ? t("users.disableAccount") : t("users.enableAccount")}</button>
            <button className="btn danger" onClick={() => setConfirm("delete")}>{t("users.delete")}</button>
          </PendingRegion>
        </Panel>
      ) : null}
      {selected && confirm ? (
        <ConfirmDialog
          title={confirm === "delete" ? t("users.delete")
            : confirm === "forceLogout" ? t("users.forceLogout")
            : confirm === "disable" ? t("users.disableAccount")
            : confirm === "resetPassword" ? t("users.resetPassword")
            : t("users.markVerified")}
          description={confirm === "delete" ? t("users.confirmDelete", { name: selected.name })
            : confirm === "forceLogout" ? t("users.confirmForceLogout", { name: selected.name })
            : confirm === "disable" ? t("users.confirmDisable", { name: selected.name })
            : confirm === "resetPassword" ? t("users.confirmResetPassword", { name: selected.name })
            : t("users.confirmVerified", { email: selected.email ?? "" })}
          requireText={confirm === "delete" ? selected.name : undefined}
          onClose={() => setConfirm(null)}
          onConfirm={() => {
            if (confirm === "delete") return removeUser(selected.id).then((result) => { if (result.ok) setSelectedId(null); });
            if (confirm === "forceLogout") return forceLogout(selected.id);
            if (confirm === "disable") return toggleUserStatus(selected.id);
            if (confirm === "resetPassword") return resetPassword(selected.id);
            if (confirm === "verify" && selected.email) return markUserEmailVerified(selected.id, selected.email);
            return undefined;
          }}
        />
      ) : null}
      {connected ? <p className="hint">{t("users.liveHint")}</p> : null}

      {creating ? (
        <Modal
          title={t("users.create")}
          onClose={() => setCreating(false)}
          footer={<PendingButton className="btn primary" form="user-form" pending={creatingPending} disabled={!form.name.trim() || !form.username.trim() || !form.password}>{t("common.create")}</PendingButton>}
        >
          <form id="user-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            if (!form.name.trim() || !form.username.trim() || !form.password) return;
            const result = await addUser({
              name: form.name.trim(), username: form.username.trim(), password: form.password,
              email: form.email.trim(), orgIds: form.orgId ? [form.orgId] : [],
            });
            if (!result.ok) return;
            setForm({ name: "", username: "", password: "", email: "", orgId: "" });
            setCreating(false);
          }}>
            <label><span>{t("users.name")}</span><input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} autoFocus /></label>
            <label><span>{t("users.username")}</span><input value={form.username} onChange={(event) => setForm({ ...form, username: event.target.value })} /></label>
            <label><span>{t("users.email")}</span><input type="email" value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} /></label>
            <label><span>{t("users.initialPassword")}</span><input type="password" value={form.password} onChange={(event) => setForm({ ...form, password: event.target.value })} /></label>
            <label className="full"><span>{t("nav.orgs")}</span><select value={form.orgId} onChange={(event) => setForm({ ...form, orgId: event.target.value })}>
              <option value="">{t("common.unspecified")}</option>
              {nodes.map(({ org, depth }) => <option key={org.id} value={org.id}>{"— ".repeat(depth)}{org.name}</option>)}
            </select></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
