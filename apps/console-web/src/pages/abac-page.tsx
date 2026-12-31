import { t } from "../i18n/index.ts";
// ABAC 策略管理
import { useState } from "react";
import { Callout, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, Status } from "../components";
import { ListFooter, ListHint, ListToolbar } from "../list-controls.tsx";
import { abacDraftOf, abacInputOf, validateABACDraft, type ABACDraft } from "../abac-policy.ts";
import type { ABACPolicyInput } from "../data.ts";
import { api } from "../api.ts";
import { useConsoleActions, useConsolePage } from "../store.tsx";
import { usePendingAction } from "../pending-action.ts";

export function ABACPage() {
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const { write } = useConsoleActions();
  const { items: policies, total, loading, error, reload } = useConsolePage(
    api.loadABACPoliciesPage, { q: query, offset, limit: 50 }, [], "abac",
  );
  const create = async (input: ABACPolicyInput) => (await write("ABAC_CREATE", { input })).ok;
  const save = async (id: string, input: ABACPolicyInput) => (await write("ABAC_SAVE", { id, input })).ok;
  const remove = async (id: string) => (await write("ABAC_DELETE", { id })).ok;
  const [editing, setEditing] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<{ id: string; name: string; kind: "delete" | "disable" } | null>(null);
  const [draft, setDraft] = useState<ABACDraft | null>(null);
  const [draftError, setDraftError] = useState<string | null>(null);
  const { pending: busy, run } = usePendingAction();
  const current = policies.find((policy) => policy.id === editing) ?? null;

  async function submit() {
    if (!draft) return;
    const invalid = validateABACDraft(draft);
    if (invalid) { setDraftError(invalid); return; }
    setDraftError(null);
    await run(async () => {
      const input = abacInputOf(draft);
      const ok = editing && current ? await save(editing, input) : await create(input);
      if (ok) { setEditing(null); setDraft(null); }
    });
  }

  async function toggle(policy: typeof policies[number]) {
    await run(async () => {
      await save(policy.id, {
        name: policy.name, effect: policy.effect, resource: policy.resource,
        action: policy.action, conditions: policy.conditions, priority: policy.priority,
        enabled: !policy.enabled,
      });
    });
  }

  return (
    <>
      <PageHead
        title={t("abac.title")}
        subtitle={t("abac.desc")}
        actions={<>
          <RefreshHint visible={loading} />
          <button className="btn" onClick={() => void reload()} disabled={loading}>{t("common.reload")}</button>
          <button className="btn primary" onClick={() => { setEditing(null); setDraft(abacDraftOf()); setDraftError(null); }}>{t("abac.create")}</button>
        </>}
      />
      <Panel>
        <ListToolbar query={search} onQuery={setSearch} placeholder={t("list.search")}>
          <button className="btn" onClick={() => { setQuery(search.trim()); setOffset(0); }}>{t("audit.filter")}</button>
        </ListToolbar>
        <div className="row c5a head"><span>{t("abac.effect")}</span><span>{t("abac.resource")}</span><span>{t("abac.action")}</span><span>{t("abac.priority")}</span><span>{t("common.status")}</span></div>
        <div className="list-scroll">
          {loading ? <LoadingRows columns={5} /> : null}
          {!loading ? policies.map((policy) => (
            <div className="row c5a" key={policy.id}>
              <span>{policy.name} · {policy.effect}</span><span className="small">{policy.resource}</span><span className="small">{policy.action}</span><span>{policy.priority}</span>
              <PendingRegion target={policy.id} className="head-actions"><Status value={policy.enabled ? "active" : "disabled"} />
                <button className="btn ghost small" onClick={() => { setEditing(policy.id); setDraft(abacDraftOf(policy)); setDraftError(null); }}>{t("common.edit")}</button>
                <button className="btn ghost small" disabled={busy} onClick={() => { if (policy.enabled) setConfirm({ id: policy.id, name: policy.name, kind: "disable" }); else void toggle(policy); }}>{policy.enabled ? t("abac.disable") : t("abac.enable")}</button>
                <button className="btn ghost small" disabled={busy} onClick={() => setConfirm({ id: policy.id, name: policy.name, kind: "delete" })}>{t("abac.delete")}</button>
              </PendingRegion>
            </div>
          )) : null}
        </div>
        <ListFooter total={total} offset={offset} limit={50} busy={loading} onPage={setOffset} />
        {!loading && !policies.length ? <EmptyState title={t("abac.empty")} description={t("abac.emptyDesc")} action={<button className="btn primary" onClick={() => setDraft(abacDraftOf())}>{t("abac.create")}</button>} /> : null}
        {error ? <ListHint role="alert">{error}</ListHint> : null}
      </Panel>

      {confirm ? (
        <ConfirmDialog
          title={confirm.kind === "delete" ? `${t("abac.delete")} · ${confirm.name}` : `${t("abac.disable")} · ${confirm.name}`}
          description={confirm.kind === "delete" ? t("abac.confirmDelete", { name: confirm.name }) : t("abac.confirmDisable", { name: confirm.name })}
          onClose={() => setConfirm(null)}
          onConfirm={() => {
            if (confirm.kind === "delete") return remove(confirm.id);
            const target = policies.find((policy) => policy.id === confirm.id);
            return target ? toggle(target) : undefined;
          }}
        />
      ) : null}

      {draft ? (
        <Modal
          title={current ? `${t("common.edit")} · ${current.name}` : t("abac.create")}
          onClose={() => { setEditing(null); setDraft(null); setDraftError(null); }}
          footer={<PendingButton className="btn primary" onClick={() => void submit()} pending={busy} busyLabel={t("common.saving")}>{t("abac.save")}</PendingButton>}
        >
          <p className="hint">{t("abac.desc")}</p>
          <div className="form-grid">
            <label><span>{t("abac.name")}</span><input aria-label={t("abac.name")} value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} autoFocus /></label>
            <label><span>{t("abac.effect")}</span><select aria-label={t("abac.effect")} value={draft.effect} onChange={(event) => setDraft({ ...draft, effect: event.target.value as ABACDraft["effect"] })}><option value="allow">allow</option><option value="deny">deny</option></select></label>
            <label><span>{t("abac.resource")}</span><input aria-label={t("abac.resource")} value={draft.resource} onChange={(event) => setDraft({ ...draft, resource: event.target.value })} /></label>
            <label><span>{t("abac.action")}</span><input aria-label={t("abac.action")} value={draft.action} onChange={(event) => setDraft({ ...draft, action: event.target.value })} /></label>
            <label><span>{t("abac.priority")}</span><input type="number" aria-label={t("abac.priority")} value={draft.priority} onChange={(event) => setDraft({ ...draft, priority: event.target.value })} /></label>
            <label className="full policy-flags"><input type="checkbox" aria-label={t("abac.enabled")} checked={draft.enabled} onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })} /><span>{t("abac.enabled")}</span></label>
            <label className="full"><span>{t("abac.conditions")}</span><small className="small subtle">{t("abac.conditionsHint")}</small>
              <textarea aria-label={t("abac.conditions")} rows={8} value={draft.conditionsText} onChange={(event) => setDraft({ ...draft, conditionsText: event.target.value })} />
            </label>
            <Callout tone="warning" className="full compact">{t("abac.emptyConditionHint")}</Callout>
            {draftError ? <p className="policy-error full" role="alert">{draftError}</p> : null}
          </div>
        </Modal>
      ) : null}
    </>
  );
}
