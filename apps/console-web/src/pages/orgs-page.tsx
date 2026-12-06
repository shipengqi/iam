import { t } from "../i18n/index.ts";
// 组织目录与组织级 MFA 策略
import { useState } from "react";
import { CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, ScopeRail } from "../components";
import { useCollections, useConsole, useOrgDirectory } from "../store";
import { useWritePending } from "../write-pending.ts";
import { MFA_FACTORS, type MfaFactor } from "../tenant-config.ts";
import { useOrgMfaPolicy } from "../use-org-mfa-policy.ts";

function OrgMfaPanel({ orgID }: { orgID: string }) {
  const { draft, loading, saving, error, errors, retry, reload, save, update, toggleFactor } = useOrgMfaPolicy(orgID);

  return (
    <Panel title={t("orgs.mfaTitle")} subtitle={t("orgs.mfaHint")}
      actions={<button className="btn small" onClick={() => void reload()} disabled={loading || saving}>{t("common.reload")}</button>}>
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
              <PendingButton className="btn primary small" pending={saving} busyLabel={t("common.saving")} disabled={loading} onClick={() => void save()}>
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
  const { origins, scope, setScope, addOrg, removeOrg } = useConsole();
  const { loading, errors, retry } = useCollections(["orgs"]);
  const creatingPending = useWritePending("ORG_CREATE");
  const [creating, setCreating] = useState(false);
  const [confirming, setConfirming] = useState(false);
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
        actions={<><RefreshHint visible={loading} /><button className="btn primary" onClick={() => setCreating(true)}>{t("orgs.create")}</button></>}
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
                  <PendingRegion target={selected.id}><button className="btn small danger" onClick={() => setConfirming(true)}>{t("common.delete")}</button></PendingRegion>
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
      {selected && confirming ? (
        <ConfirmDialog
          title={`${t("common.delete")} · ${selected.name}`}
          description={t("orgs.confirmDelete", { name: selected.name, members: selected.memberCount, bindings: selected.bindingCount })}
          requireText={selected.name}
          onClose={() => setConfirming(false)}
          onConfirm={() => removeOrg(selected.id).then((result) => { if (result.ok) setScope(null); })}
        />
      ) : null}
      {creating ? (
        <Modal
          title={t("orgs.create")}
          onClose={() => setCreating(false)}
          footer={<PendingButton className="btn primary" form="org-form" pending={creatingPending} disabled={!name.trim()}>{t("common.create")}</PendingButton>}
        >
          <form id="org-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            if (!name.trim()) return;
            const result = await addOrg({ name: name.trim(), code: code.trim() || name.trim(), ...(parentId ? { parentId } : {}) });
            if (!result.ok) return;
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
