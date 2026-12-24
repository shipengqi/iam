import { t } from "../i18n/index.ts";
// 用户目录
import { useEffect, useState } from "react";
import { Callout, CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, ScopeRail, Status } from "../components";
import { ListFooter, ListHint, ListToolbar } from "../list-controls.tsx";
import { api } from "../api.ts";
import { saveFile } from "../download.ts";
import type { User } from "../data.ts";
import { itemInPage } from "../page-read.ts";
import { useCollections, useConsole, useOrgDirectory, useConsolePage } from "../store";
import { OrgPicker } from "../org-picker.tsx";
import { OrgMultiPicker } from "../org-multi-picker.tsx";
import {
  draftFromUser, hasEmailChanges, hasOrgChanges, hasPhoneChanges, hasProfileChanges,
  profilePatch, validateEmail, validatePhone, validateProfileDraft,
  type UserProfileDraft,
} from "../user-profile.ts";
import { useWritePending } from "../write-pending.ts";
import { statusLabel } from "../status.ts";
import { formatInstant } from "../audit-time.ts";

type EditSection = "profile" | "phone" | "email" | "orgs";

const emptyEditErrors = (): Record<EditSection, string | null> => ({
  profile: null, phone: null, email: null, orgs: null,
});

export function UsersPage() {
  const { origins, scope, setScope, connected, notify, addUser, saveUserProfile, updateUserPhone, updateUserEmail, toggleUserStatus, removeUser, resetPassword, forceLogout, unlockUser, resendUserEmailVerification, markUserEmailVerified, assignUserOrgs } = useConsole();
  const { loading, errors, retry } = useCollections(["users", "orgs"]);
  const creatingPending = useWritePending("USER_CREATE");
  const profilePending = useWritePending("USER_UPDATE");
  const phonePending = useWritePending("USER_PHONE_UPDATE");
  const emailPending = useWritePending("USER_EMAIL_UPDATE");
  const orgsPending = useWritePending("USER_ORGS_UPDATE");
  const [exportingUsers, setExportingUsers] = useState(false);
  const [memberships, setMemberships] = useState<Array<{ id: string; org_id: string; status: string }>>([]);
  const [membershipBusy, setMembershipBusy] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("all");
  const [offset, setOffset] = useState(0);
  const usersPage = useConsolePage((pageQuery) => api.loadUsersPage(pageQuery), { q: query, status, orgId: scope ?? undefined, offset, limit: 50 }, [], "users");
  useEffect(() => { setOffset(0); }, [scope]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [draft, setDraft] = useState<UserProfileDraft | null>(null);
  const [baseline, setBaseline] = useState<UserProfileDraft | null>(null);
  const [editErrors, setEditErrors] = useState(emptyEditErrors);
  const [confirm, setConfirm] = useState<"delete" | "forceLogout" | "disable" | "resetPassword" | "verify" | null>(null);
  const [form, setForm] = useState({ name: "", username: "", password: "", email: "", orgId: "" });
  const directory = useOrgDirectory();
  const nodes = directory.flatten();

  const filtered = usersPage.items;
  const selected = usersPage.items.find((user) => user.id === selectedId) || filtered[0] || null;
  const orgName = (id: string) => directory.name(id);
  useEffect(() => {
    if (!selected) { setMemberships([]); return; }
    let live = true;
    void api.getUserMemberships(selected.id)
      .then((res) => {
        if (!live) return;
        const list = Array.isArray(res) ? res : (res.items ?? []);
        setMemberships(list);
      })
      .catch(() => { if (live) setMemberships([]); });
    return () => { live = false; };
  }, [selected?.id]);

  async function exportUsersCsv() {
    if (exportingUsers) return;
    setExportingUsers(true);
    try {
      const file = await api.exportUsers({ q: query, status, orgId: scope ?? undefined });
      saveFile(file.filename, file.blob);
    } catch (err) {
      notify(err instanceof Error ? err.message : "导出用户失败", "error");
    } finally {
      setExportingUsers(false);
    }
  }

  async function toggleMembership(m: { id: string; org_id: string; status: string }) {
    if (!selected || membershipBusy) return;
    const nextStatus = m.status === "suspended" ? "active" : "suspended";
    setMembershipBusy(m.id);
    try {
      await api.setMembershipStatus(m.org_id, m.id, nextStatus);
      setMemberships((prev) => prev.map((item) => (item.id === m.id ? { ...item, status: nextStatus } : item)));
      notify(nextStatus === "suspended" ? "已暂停该组织成员关系" : "已恢复该组织成员关系", "info");
    } catch (err) {
      notify(err instanceof Error ? err.message : "更新成员状态失败", "error");
    } finally {
      setMembershipBusy(null);
    }
  }
  // 详情/确认引用的用户只能来自当前页；全局 users 只保留前若干条，越界条目查不到。
  const editedUser = itemInPage(usersPage, editing);

  function openEditor(user: User) {
    const initial = draftFromUser(user);
    setEditing(user.id);
    setDraft(initial);
    setBaseline(initial);
    setEditErrors(emptyEditErrors());
  }

  function closeEditor() {
    setEditing(null);
    setDraft(null);
    setBaseline(null);
    setEditErrors(emptyEditErrors());
  }

  function markSaved(saved: Partial<UserProfileDraft>) {
    if (!draft || !baseline) return;
    setBaseline({ ...baseline, ...saved });
    setDraft({ ...draft, ...saved });
    setEditErrors(emptyEditErrors());
  }

  function sectionError(section: EditSection, message: string) {
    setEditErrors({ ...editErrors, [section]: message });
  }

  async function saveProfile() {
    if (!editing || !draft || !baseline) return;
    const invalid = validateProfileDraft(draft);
    if (invalid) return sectionError("profile", invalid);
    const patch = profilePatch(baseline, draft);
    if (!Object.keys(patch).length) return sectionError("profile", t("users.noChanges"));
    const result = await saveUserProfile(editing, patch);
    if (!result.ok) return sectionError("profile", result.message);
    markSaved({ name: draft.name.trim(), avatarUrl: draft.avatarUrl.trim() });
  }

  async function savePhone() {
    if (!editing || !draft || !baseline) return;
    const invalid = validatePhone(draft.phone);
    if (invalid) return sectionError("phone", invalid);
    if (!hasPhoneChanges(baseline, draft)) return sectionError("phone", t("users.noChanges"));
    const result = await updateUserPhone(editing, draft.phone.trim());
    if (!result.ok) return sectionError("phone", result.message);
    markSaved({ phone: draft.phone.trim() });
  }

  async function saveEmail() {
    if (!editing || !draft || !baseline) return;
    const invalid = validateEmail(draft.email);
    if (invalid) return sectionError("email", invalid);
    if (!hasEmailChanges(baseline, draft)) return sectionError("email", t("users.noChanges"));
    const result = await updateUserEmail(editing, draft.email.trim());
    if (!result.ok) return sectionError("email", result.message);
    markSaved({ email: draft.email.trim() });
  }

  async function saveOrgs() {
    if (!editing || !draft || !baseline) return;
    if (!hasOrgChanges(baseline, draft)) return sectionError("orgs", t("users.noChanges"));
    const result = await assignUserOrgs(editing, draft.orgIds);
    if (!result.ok) return sectionError("orgs", result.message);
    markSaved({ orgIds: [...draft.orgIds] });
  }

  return (
    <>
      <PageHead
        title={t("nav.users")}
        subtitle={t("users.desc")}
        origin={origins.users}
        actions={<><RefreshHint visible={loading} /><PendingButton className="btn" pending={exportingUsers} busyLabel="导出中…" onClick={() => void exportUsersCsv()}>导出 CSV</PendingButton><button className="btn primary" onClick={() => setCreating(true)}>{t("users.create")}</button></>}
      />
      <CollectionErrors errors={errors} retry={retry} />
      <div className="split">
        <ScopeRail title={t("common.scope")} nodes={nodes} selected={scope} onSelect={setScope} />
        <div className="split-main">
          <ListToolbar query={search} onQuery={setSearch} placeholder={t("users.searchPlaceholder")}>
            <div className="segmented" role="group" aria-label={t("users.statusFilter")}>
              {[
                ["all", t("common.all")],
                ["active", statusLabel("active")],
                ["disabled", statusLabel("disabled")],
              ].map(([value, label]) => (
                <button key={value} className={status === value ? "active" : ""} onClick={() => { setStatus(value); setOffset(0); }}>{label}</button>
              ))}
            </div>
            <button className="btn" onClick={() => { setQuery(search.trim()); setOffset(0); }}>{t("audit.filter")}</button>
          </ListToolbar>
          <p className="hint main-hint">{t("users.scopeHint")}</p>
          {usersPage.loading ? <LoadingRows columns={4} /> : null}
          {usersPage.error ? <ListHint role="alert">{usersPage.error}</ListHint> : null}
          {!usersPage.loading && !usersPage.error && filtered.length ? (
            <>
              <div className="row c4 head"><span>{t("users.name")}</span><span>{t("common.status")}</span><span>{t("nav.orgs")}</span><span className="right">{t("users.lastLogin")}</span></div>
              <div className="list-scroll">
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
              </div>
              <ListFooter total={usersPage.total} offset={usersPage.offset} limit={usersPage.limit} busy={usersPage.loading} onPage={setOffset} />
            </>
          ) : null}
          {!loading && !usersPage.loading && !usersPage.error && !filtered.length ? (
            <EmptyState title={t("users.noMatch")} description={t("users.noMatchDesc")} />
          ) : null}
        </div>
      </div>

      {selected ? (
        <Panel
          className="user-detail"
          title={`${selected.name} · 用户详情`}
          subtitle={t("users.detailHint")}
          actions={<button className="btn" onClick={() => openEditor(selected)}>{t("users.edit")}</button>}
        >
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
          {memberships.length > 0 ? (
            <div className="panel-body" style={{ borderTop: "1px solid var(--iam-line)" }}>
              <div className="subtle small" style={{ marginBottom: 6 }}>组织成员关系状态</div>
              {memberships.map((m) => (
                <div className="field-row" key={m.id}>
                  <span>{orgName(m.org_id)} <span className="pill">{m.status}</span></span>
                  <button
                    className="btn ghost small"
                    disabled={membershipBusy === m.id}
                    onClick={() => void toggleMembership(m)}
                  >
                    {m.status === "suspended" ? "恢复成员" : "暂停成员"}
                  </button>
                </div>
              ))}
            </div>
          ) : null}
          <PendingRegion target={selected.id} className="panel-body" style={{ borderTop: "1px solid var(--iam-line)", display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className="btn" disabled={!selected.lockedUntil} onClick={() => void unlockUser(selected.id)}>{t("users.unlock")}</button>
            <button className="btn" onClick={() => setConfirm("resetPassword")}>{t("users.resetPassword")}</button>
            <button className="btn" onClick={() => setConfirm("forceLogout")}>{t("users.forceLogout")}</button>
            <button className="btn" disabled={selected.status !== "active" || !selected.email || selected.emailVerifiedAt !== null} onClick={() => void resendUserEmailVerification(selected.id)}>{t("users.resendVerification")}</button>
            <button className="btn" disabled={selected.status !== "active" || !selected.email || selected.emailVerifiedAt !== null} onClick={() => setConfirm("verify")}>{t("users.markVerified")}</button>
            <button className="btn" onClick={() => { if (selected.status === "active") setConfirm("disable"); else void toggleUserStatus(selected.id, selected.status); }}>{selected.status === "active" ? t("users.disableAccount") : t("users.enableAccount")}</button>
            <button className="btn danger" onClick={() => setConfirm("delete")}>{t("users.delete")}</button>
          </PendingRegion>
        </Panel>
      ) : null}
      {editing && draft && baseline ? (
        <Modal
          title={`${t("users.edit")} · ${editedUser?.name ?? editing}`}
          onClose={closeEditor}
          footer={<button className="btn primary" onClick={closeEditor}>{t("common.close")}</button>}
        >
          <p className="hint">{t("users.editHint")}</p>
          <div className="form-grid">
            <span className="full th">{t("users.basicInfo")}</span>
            <label><span>{t("users.name")}</span><input value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} /></label>
            <label className="full"><span>{t("users.avatarUrl")}</span><input value={draft.avatarUrl} onChange={(event) => setDraft({ ...draft, avatarUrl: event.target.value })} /></label>
            <span className="hint full">{t("users.avatarHint")}</span>
            {editErrors.profile ? <p className="policy-error full" role="alert">{editErrors.profile}</p> : null}
            <span className="full">
              <PendingButton className="btn" pending={profilePending} disabled={!hasProfileChanges(baseline, draft)} onClick={() => void saveProfile()}>{t("users.saveProfile")}</PendingButton>
            </span>

            <span className="full th">{t("users.phone")}</span>
            <label className="full"><span>{t("users.phone")}</span><input value={draft.phone} onChange={(event) => setDraft({ ...draft, phone: event.target.value })} /></label>
            <Callout tone="warning" className="full compact">{t("users.phoneChangeWarning")}</Callout>
            {editErrors.phone ? <p className="policy-error full" role="alert">{editErrors.phone}</p> : null}
            <span className="full">
              <PendingButton className="btn" pending={phonePending} disabled={!hasPhoneChanges(baseline, draft)} onClick={() => void savePhone()}>{t("users.savePhone")}</PendingButton>
            </span>

            <span className="full th">{t("users.email")}</span>
            <label className="full"><span>{t("users.email")}</span><input type="email" value={draft.email} onChange={(event) => setDraft({ ...draft, email: event.target.value })} /></label>
            <Callout tone="warning" className="full compact">{t("users.emailChangeWarning")}</Callout>
            {editErrors.email ? <p className="policy-error full" role="alert">{editErrors.email}</p> : null}
            <span className="full">
              <PendingButton className="btn" pending={emailPending} disabled={!hasEmailChanges(baseline, draft)} onClick={() => void saveEmail()}>{t("users.saveEmail")}</PendingButton>
            </span>

            <span className="full th">{t("nav.orgs")}</span>
            <Callout tone="warning" className="full compact">{t("users.orgChangeWarning")}</Callout>
            <div className="full">
              <OrgMultiPicker value={draft.orgIds} onChange={(orgIds) => setDraft({ ...draft, orgIds })} />
            </div>
            {editErrors.orgs ? <p className="policy-error full" role="alert">{editErrors.orgs}</p> : null}
            <span className="full">
              <PendingButton className="btn" pending={orgsPending} disabled={!hasOrgChanges(baseline, draft)} onClick={() => void saveOrgs()}>{t("users.saveOrgs")}</PendingButton>
            </span>
          </div>
        </Modal>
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
            if (confirm === "disable") return toggleUserStatus(selected.id, selected.status);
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
            <label className="full"><span>{t("nav.orgs")}</span><OrgPicker value={form.orgId} onChange={(orgId) => setForm({ ...form, orgId })} nullLabel={t("users.noOrg")} /></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
