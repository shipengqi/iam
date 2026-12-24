import { t } from "../i18n/index.ts";
// 组织目录与组织级 MFA 策略
import { useEffect, useMemo, useState } from "react";
import { CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, OriginBadge, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, ScopeRail } from "../components";
import { ListHint, ListToolbar } from "../list-controls.tsx";
import { api } from "../api.ts";
import { createOrgDirectory } from "../org-directory.ts";
import type { Org } from "../data.ts";
import { useCollections, useConsole, useOrgDirectory } from "../store";
import { OrgPicker } from "../org-picker.tsx";
import { useWritePending } from "../write-pending.ts";
import { MFA_FACTORS, type MfaFactor } from "../tenant-config.ts";
import { useOrgMfaPolicy } from "../use-org-mfa-policy.ts";
import { isValidOrgCode, suggestOrgCode } from "../org-code.ts";

function OrgMfaPanel({ orgID }: { orgID: string }) {
  const { draft, origin, loading, saving, error, errors, retry, reload, save, update, toggleFactor } = useOrgMfaPolicy(orgID);
  // 没读到当前组织的策略时不给保存：基准可能属于上一个组织或已经过期。
  const canSave = origin === "live";

  return (
    <Panel title={t("orgs.mfaTitle")} subtitle={t("orgs.mfaHint")}
      actions={<><OriginBadge origin={origin} /><button className="btn small" onClick={() => void reload()} disabled={loading || saving}>{t("common.reload")}</button></>}>
      <div className="panel-body">
        {loading ? <p className="small">{t("common.loading")}</p> : null}
        <CollectionErrors errors={errors} retry={retry} />
        {error && !Object.keys(errors).length ? <p className="policy-error" role="alert">{error}</p> : null}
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
              <PendingButton className="btn primary small" pending={saving} busyLabel={t("common.saving")} disabled={loading || !canSave} onClick={() => void save()}>
                {t("orgs.mfaSave")}
              </PendingButton>
            </div>
          </div>
        ) : null}
      </div>
    </Panel>
  );
}

export function OrgsPage() {
  const { origins, scope, setScope, addOrg, removeOrg, notify } = useConsole();
  const { loading, errors, retry } = useCollections(["orgs"]);
  const creatingPending = useWritePending("ORG_CREATE");
  const [creating, setCreating] = useState(false);
  const [moving, setMoving] = useState(false);
  const [moveParentId, setMoveParentId] = useState("");
  const [moveBusy, setMoveBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [codeEdited, setCodeEdited] = useState(false);
  const [parentId, setParentId] = useState("");
  const [orgSearch, setOrgSearch] = useState("");
  const [orgQuery, setOrgQuery] = useState("");
  const [orgResults, setOrgResults] = useState<Org[] | null>(null);
  const [orgSearching, setOrgSearching] = useState(false);
  const directory = useOrgDirectory();
  const allNodes = useMemo(() => directory.flatten(), [directory]);
  useEffect(() => {
    if (!orgQuery) { setOrgResults(null); setOrgSearching(false); return; }
    let live = true;
    setOrgSearching(true);
    api.loadOrgs({ q: orgQuery, offset: 0, limit: 200 }).then((orgs) => {
      if (live) setOrgResults(orgs);
    }).catch(() => { if (live) setOrgResults([]); }).finally(() => { if (live) setOrgSearching(false); });
    return () => { live = false; };
  }, [orgQuery]);
  const searchDirectory = useMemo(() => orgResults ? createOrgDirectory(orgResults) : null, [orgResults]);
  const activeDirectory = searchDirectory ?? directory;
  const nodes = searchDirectory ? searchDirectory.flatten() : allNodes;
  const selected = activeDirectory.org(scope ?? "") || null;
  const openCreate = () => {
    setName(""); setCode(""); setCodeEdited(false); setParentId(scope ?? ""); setCreating(true);
  };
  const trimmedName = name.trim();
  const trimmedCode = code.trim();
  const codeError = !trimmedCode
    ? t("orgs.error.codeRequired")
    : !isValidOrgCode(trimmedCode)
      ? t("orgs.error.codeInvalid")
      : allNodes.some((node) => node.org.code === trimmedCode)
        ? t("orgs.error.codeDuplicate")
        : "";
  const canCreate = Boolean(trimmedName && !codeError);

  return (
    <>
      <PageHead
        title={t("nav.orgs")}
        subtitle={t("orgs.desc")}
        origin={origins.orgs}
        actions={<><RefreshHint visible={loading} /><button className="btn primary" onClick={openCreate}>{t("orgs.create")}</button></>}
      />
      <CollectionErrors errors={errors} retry={retry} />
      <ListToolbar
        query={orgSearch}
        onQuery={(value) => { setOrgSearch(value); if (!value.trim()) setOrgQuery(""); }}
        placeholder={t("orgs.searchPlaceholder")}
      >
        <button className="btn" onClick={() => setOrgQuery(orgSearch.trim())}>{t("audit.filter")}</button>
      </ListToolbar>
      {orgQuery ? (
        <ListHint>{orgSearching ? t("common.loading") : t("list.loaded", { start: nodes.length ? 1 : 0, end: nodes.length, total: allNodes.length })}</ListHint>
      ) : null}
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
                    path: activeDirectory.ancestors(selected.id).map((org) => org.name).join(" / ") || "—",
                    children: directory.children(selected.id).length,
                    members: selected.memberCount ?? "—",
                  })}</p>
                </div>
                <div className="head-actions">
                  <button className="btn small" onClick={() => { setMoveParentId(selected.parentId ?? ""); setMoving(true); }}>移动组织</button>
                  <PendingRegion target={selected.id}><button className="btn small danger" onClick={() => setConfirming(true)}>{t("common.delete")}</button></PendingRegion>
                </div>
              </div>
              <div className="two-col" style={{ borderTop: "1px solid var(--iam-selected)", paddingTop: 14 }}>
                <div className="card"><div className="subtle">{t("orgs.members")}</div><div className="mono" style={{ fontSize: 15, fontWeight: 600 }}>{selected.memberCount ?? "—"}</div></div>
                <div className="card"><div className="subtle">{t("orgs.roleBindings")}</div><div className="mono" style={{ fontSize: 15, fontWeight: 600 }}>{selected.bindingCount ?? "—"}</div></div>
              </div>
              <div style={{ marginTop: 14 }}>
                {/* 每个组织一个独立面板实例：切换组织即重挂载，不沿用上一个组织的草稿与基准。 */}
                <OrgMfaPanel key={selected.id} orgID={selected.id} />
              </div>
              <p className="hint">{t("orgs.inheritHint")}</p>
            </div>
          ) : (
            <EmptyState
              title={t("orgs.select")}
              description={t("orgs.emptyDesc")}
              action={<button className="btn primary" onClick={openCreate}>{t("orgs.create")}</button>}
            />
          )}
        </div>
      </div>
      {selected && moving ? (
        <Modal
          title={`移动组织 · ${selected.name}`}
          onClose={() => setMoving(false)}
          footer={<PendingButton className="btn primary" form="org-move-form" pending={moveBusy}>{t("common.save")}</PendingButton>}
        >
          <form id="org-move-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            setMoveBusy(true);
            try {
              await api.moveOrg(selected.id, moveParentId || null);
              notify("组织已移动", "info");
              setMoving(false);
              retry();
            } catch (err) {
              notify(err instanceof Error ? err.message : "移动组织失败", "error");
            } finally {
              setMoveBusy(false);
            }
          }}>
            <label className="full"><span>目标上级组织</span><OrgPicker value={moveParentId} onChange={setMoveParentId} nullLabel={t("orgs.noParent")} /></label>
          </form>
        </Modal>
      ) : null}
      {selected && confirming ? (
        <ConfirmDialog
          title={`${t("common.delete")} · ${selected.name}`}
          description={t("orgs.confirmDelete", { name: selected.name, members: selected.memberCount ?? "—", bindings: selected.bindingCount ?? "—" })}
          requireText={selected.name}
          onClose={() => setConfirming(false)}
          onConfirm={() => removeOrg(selected.id).then((result) => { if (result.ok) setScope(null); })}
        />
      ) : null}
      {creating ? (
        <Modal
          title={t("orgs.create")}
          onClose={() => setCreating(false)}
          footer={<PendingButton className="btn primary" form="org-form" pending={creatingPending} disabled={!canCreate}>{t("common.create")}</PendingButton>}
        >
          <form id="org-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            if (!canCreate) return;
            const result = await addOrg({ name: trimmedName, code: trimmedCode, ...(parentId ? { parentId } : {}) });
            if (!result.ok) return;
            setName(""); setCode(""); setCodeEdited(false); setParentId(""); setCreating(false);
          }}>
            <label className="full"><span>{t("orgs.name")}</span><input value={name} onChange={(event) => {
              const next = event.target.value;
              setName(next);
              if (!codeEdited) setCode(suggestOrgCode(next));
            }} placeholder={t("orgs.namePlaceholder")} autoFocus /></label>
            <label className="full"><span>{t("orgs.code")}</span><input value={code} onChange={(event) => {
              setCodeEdited(true); setCode(event.target.value);
            }} aria-invalid={Boolean(codeError) && (Boolean(trimmedName) || codeEdited)} placeholder="algorithm" /></label>
            <p className="hint full">{t("orgs.codeHint")}</p>
            <p className="hint full">{t("orgs.codeFinal", { code: trimmedCode || "—" })}</p>
            {codeError && (Boolean(trimmedName) || codeEdited) ? <p className="policy-error full" role="alert">{codeError}</p> : null}
            <label><span>{t("orgs.parent")}</span><OrgPicker value={parentId} onChange={setParentId} nullLabel={t("orgs.noParent")} /></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
