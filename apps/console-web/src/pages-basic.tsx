import { t } from "./i18n/index.ts";
// 概览 / 组织 / 用户

import { useMemo, useState } from "react";
import { CollectionErrors, EmptyState, LoadingRows, Modal, OriginBadge, PageHead, Panel, ScopeRail, Status } from "./components";
import { useCollections, useConsole, useOrgDirectory } from "./store";
import { overviewMetrics } from "./origins.ts";
import { statusLabel } from "./status.ts";
import { formatInstant } from "./audit-time.ts";
import { MFA_FACTORS, type MfaFactor } from "./tenant-config.ts";
import { useOrgMfaPolicy } from "./use-org-mfa-policy.ts";

export function OverviewPage() {
  const { data, origins, setPage, notify } = useConsole();
  const { loading, errors, retry } = useCollections(["audit", "users", "orgs", "apps"]);
  const now = new Date().toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" });

  return (
    <>
      <PageHead
        title={t("nav.overview")}
        subtitle={data.tenant.name}
        meta={t("overview.asOf", { time: now })}
      />
      <CollectionErrors errors={errors} retry={retry} />
      <div className="metrics">
        {overviewMetrics(data, origins).map((metric) => (
          <div className="metric" key={metric.collection}>
            <span>{metric.label}</span>
            <b className="mono">{metric.origin === "live" ? metric.value : "—"}</b>
            <OriginBadge origin={metric.origin} />
          </div>
        ))}
      </div>
      {loading ? <div style={{ marginTop: 12 }}><Panel><LoadingRows /></Panel></div> : null}
      <div className="two-col" style={{ marginTop: 12 }}>
        <Panel title={t("overview.pending")} actions={<OriginBadge origin={origins.pending} />}>
          {data.pending.map((item) => (
            <div className="card-line" key={item.id}>
              <div>
                <div>{item.text}</div>
                <div className="subtle">{formatInstant(item.occurredAt)} · {item.action}</div>
              </div>
              <button className="btn small" onClick={() => notify(t("overview.opened", { item: item.text }), "info")}>{item.action}</button>
            </div>
          ))}
          {!data.pending.length ? <EmptyState title={t("overview.noPending")} description={t("overview.emptyPendingDesc")} /> : null}
        </Panel>
        <Panel title={t("overview.recentActivity")} actions={<OriginBadge origin={origins.activities} />}>
          {data.activities.map((item) => (
            <div className="activity" key={item.id}>
              <i className={`status-dot ${item.tone}`} />
              <span className="text">{item.text}</span>
              <span className="mono small">{formatInstant(item.occurredAt)}</span>
            </div>
          ))}
          <div className="hint"><button className="btn ghost small" onClick={() => setPage("audit")}>{t("overview.viewAllAudit")}</button></div>
        </Panel>
      </div>
    </>
  );
}

function OrgMfaPanel({ orgID }: { orgID: string }) {
  const { draft, loading, saving, error, reload, save, update, toggleFactor } = useOrgMfaPolicy(orgID);

  return (
    <Panel title={t("orgs.mfaTitle")} subtitle={t("orgs.mfaHint")}
      actions={<button className="btn small" onClick={() => void reload()} disabled={loading || saving}>{t("common.reload")}</button>}>
      <div className="panel-body">
        {loading ? <p className="small">{t("common.loading")}</p> : null}
        {error ? <p className="policy-error" role="alert">{error}</p> : null}
        {draft ? (
          <div className="form-grid">
            <div className="full policy-flags">
              <label>
                <input type="checkbox" aria-label={t("orgs.mfaRequire")} checked={draft.require_mfa}
                  onChange={(event) => update({ require_mfa: event.target.checked })} />
                <span>{t("orgs.mfaRequire")}</span>
              </label>
            </div>
            <div className="full policy-flags" aria-label={t("policies.allowedMfaMethods")}>
              {MFA_FACTORS.map((factor) => (
                <label key={factor}>
                  <input type="checkbox" aria-label={t(`policies.mfaFactor.${factor}`)} checked={draft.allowed_factors.includes(factor)}
                    onChange={() => toggleFactor(factor as MfaFactor)} />
                  <span>{t(`policies.mfaFactor.${factor}`)}</span>
                </label>
              ))}
            </div>
            <p className="full small subtle">{t("orgs.mfaScopeHint")}</p>
            <div className="full">
              <button className="btn primary small" disabled={saving || loading} onClick={() => void save()}>
                {saving ? t("common.saving") : t("orgs.mfaSave")}
              </button>
            </div>
          </div>
        ) : null}
      </div>
    </Panel>
  );
}

export function OrgsPage() {
  const { origins, scope, setScope, addOrg, removeOrg } = useConsole();
  const { loading, errors, retry } = useCollections(["orgs"]);
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [parentId, setParentId] = useState("");
  const directory = useOrgDirectory();
  const nodes = directory.flatten();
  const selected = directory.org(scope ?? "") || null;

  return (
    <>
      <PageHead
        title={t("nav.orgs")}
        subtitle={t("orgs.desc")}
        origin={origins.orgs}
        actions={<button className="btn primary" onClick={() => setCreating(true)}>{t("orgs.create")}</button>}
      />
      <CollectionErrors errors={errors} retry={retry} />
      <div className="split wide">
        <ScopeRail title={t("nav.orgs")} nodes={nodes} selected={scope} onSelect={setScope} />
        <div className="split-main">
          {loading ? <div className="split-inner"><LoadingRows rows={2} columns={2} /></div> : null}
          {selected ? (
            <div className="split-inner">
              <div className="page-head" style={{ marginBottom: 14 }}>
                <div>
                  <h2>{selected.name}</h2>
                  <p className="subtle">{t("orgs.pathSummary", {
                    path: directory.ancestors(selected.id).map((org) => org.name).join(" / ") || "—",
                    children: directory.children(selected.id).length,
                    members: selected.memberCount,
                  })}</p>
                </div>
                <div className="head-actions">
                  <span className="subtle">{t("orgs.edit")}</span>
                  <button className="btn small danger" onClick={() => { removeOrg(selected.id); setScope(null); }}>{t("common.delete")}</button>
                </div>
              </div>
              <div className="two-col" style={{ borderTop: "1px solid var(--iam-selected)", paddingTop: 14 }}>
                <div className="card"><div className="subtle">{t("orgs.members")}</div><div className="mono" style={{ fontSize: 15, fontWeight: 600 }}>{selected.memberCount}</div></div>
                <div className="card"><div className="subtle">{t("orgs.roleBindings")}</div><div className="mono" style={{ fontSize: 15, fontWeight: 600 }}>{selected.bindingCount}</div></div>
              </div>
              <div style={{ marginTop: 14 }}>
                <OrgMfaPanel orgID={selected.id} />
              </div>
              <p className="hint">{t("orgs.inheritHint")}</p>
            </div>
          ) : (
            <EmptyState
              title={t("orgs.select")}
              description={t("orgs.emptyDesc")}
              action={<button className="btn primary" onClick={() => setCreating(true)}>{t("orgs.create")}</button>}
            />
          )}
        </div>
      </div>
      {creating ? (
        <Modal
          title={t("orgs.create")}
          onClose={() => setCreating(false)}
          footer={<button className="btn primary" form="org-form" disabled={!name.trim()}>{t("common.create")}</button>}
        >
          <form id="org-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!name.trim()) return;
            addOrg({ name: name.trim(), code: code.trim() || name.trim(), ...(parentId ? { parentId } : {}) });
            setName(""); setCode(""); setParentId(""); setCreating(false);
          }}>
            <label className="full"><span>{t("orgs.name")}</span><input value={name} onChange={(event) => setName(event.target.value)} placeholder={t("orgs.namePlaceholder")} autoFocus /></label>
            <label><span>{t("orgs.code")}</span><input value={code} onChange={(event) => setCode(event.target.value)} placeholder="algorithm" /></label>
            <label><span>{t("orgs.parent")}</span><select value={parentId} onChange={(event) => setParentId(event.target.value)}>
              <option value="">{t("orgs.noParent")}</option>
              {nodes.map(({ org, depth }) => <option key={org.id} value={org.id}>{"— ".repeat(depth)}{org.name}</option>)}
            </select></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

export function UsersPage() {
  const { data, origins, scope, setScope, connected, addUser, toggleUserStatus, removeUser, resetPassword, forceLogout, unlockUser, resendUserEmailVerification, markUserEmailVerified } = useConsole();
  const { loading, errors, retry } = useCollections(["users", "orgs"]);
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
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
        actions={<button className="btn primary" onClick={() => setCreating(true)}>{t("users.create")}</button>}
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
          <div className="panel-body" style={{ borderTop: "1px solid var(--iam-line)", display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className="btn" disabled={!selected.lockedUntil} onClick={() => unlockUser(selected.id)}>{t("users.unlock")}</button>
            <button className="btn" onClick={() => resetPassword(selected.id)}>{t("users.resetPassword")}</button>
            <button className="btn" onClick={() => forceLogout(selected.id)}>{t("users.forceLogout")}</button>
            <button className="btn" disabled={selected.status !== "active" || !selected.email || selected.emailVerifiedAt !== null} onClick={() => resendUserEmailVerification(selected.id)}>{t("users.resendVerification")}</button>
            <button className="btn" disabled={selected.status !== "active" || !selected.email || selected.emailVerifiedAt !== null} onClick={() => { if (window.confirm(t("users.confirmVerified", { email: selected.email }))) markUserEmailVerified(selected.id, selected.email); }}>{t("users.markVerified")}</button>
            <button className="btn" onClick={() => toggleUserStatus(selected.id)}>{selected.status === "active" ? t("users.disableAccount") : t("users.enableAccount")}</button>
            <button className="btn danger" onClick={() => { removeUser(selected.id); setSelectedId(null); }}>{t("users.delete")}</button>
          </div>
        </Panel>
      ) : null}
      {connected ? <p className="hint">{t("users.liveHint")}</p> : null}

      {creating ? (
        <Modal
          title={t("users.create")}
          onClose={() => setCreating(false)}
          footer={<button className="btn primary" form="user-form" disabled={!form.name.trim() || !form.username.trim() || !form.password}>{t("common.create")}</button>}
        >
          <form id="user-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!form.name.trim() || !form.username.trim() || !form.password) return;
            addUser({
              name: form.name.trim(), username: form.username.trim(), password: form.password,
              email: form.email.trim(), orgIds: form.orgId ? [form.orgId] : [],
            });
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
