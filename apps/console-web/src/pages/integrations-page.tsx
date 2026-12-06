import { t } from "../i18n/index.ts";
// SCIM / Webhook 集成
import { useState } from "react";
import { CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, OriginBadge, PageHead, Panel, PendingButton, RefreshHint, Status } from "../components";
import { useCollections, useConsole } from "../store";
import { useWritePending } from "../write-pending.ts";

export function IntegrationsPage() {
  const { data, origins, addScimToken, removeScimToken } = useConsole();
  const { loading, errors, retry } = useCollections(["scimTokens"]);
  const addingPending = useWritePending("SCIM_TOKEN_CREATE");
  const [addingToken, setAddingToken] = useState(false);
  const [confirmToken, setConfirmToken] = useState<string | null>(null);
  const [tokenName, setTokenName] = useState("");
  const confirmingToken = data.scimTokens.find((token) => token.id === confirmToken) ?? null;

  return (
    <>
      <PageHead title={t("nav.integrations")} subtitle={t("integrations.desc")} />
      <CollectionErrors errors={errors} retry={retry} />
      <div className="two-col">
        <Panel title="SCIM Token" subtitle={t("integrations.scimDesc")}
          actions={<><RefreshHint visible={loading} /><OriginBadge origin={origins.scimTokens} /><button className="btn primary" onClick={() => setAddingToken(true)}>{t("integrations.createToken")}</button></>}>
          <div className="row c4 head"><span>{t("common.name")}</span><span>{t("identity.prefix")}</span><span>{t("integrations.lastUsed")}</span><span>{t("permissions.action")}</span></div>
          {loading ? <LoadingRows columns={4} /> : null}
          {!loading ? data.scimTokens.map((token) => (
            <div className="row c4" key={token.id}>
              <span>{token.name}</span><span className="mono small">{token.prefix}</span><span className="mono small">{token.lastUsed || "—"}</span>
              <button className="btn ghost small" onClick={() => setConfirmToken(token.id)}>{t("integrations.revoke")}</button>
            </div>
          )) : null}
          {!loading && !data.scimTokens.length ? <EmptyState title={t("integrations.noTokens")} description={t("integrations.tokenDesc")} /> : null}
        </Panel>
        <Panel title="Webhook" subtitle={t("integrations.hmacHint")}
          actions={<><OriginBadge origin={origins.webhooks} /><button className="btn primary" disabled title={t("common.unavailable")}>{t("integrations.addWebhookUnavailable")}</button></>}>
          <div className="row c4 head"><span>{t("common.name")}</span><span>{t("audit.event")}</span><span>{t("common.status")}</span><span>{t("permissions.action")}</span></div>
          {data.webhooks.map((item) => (
            <div className="row c4" key={item.id}>
              <span>{item.name}</span><span className="small">{item.events}</span><span><Status value={item.status} /></span>
              <span className="head-actions"><button className="btn ghost small" disabled title={t("common.unavailable")}>{item.status === "active" ? t("common.disable") : t("common.enable")}</button><button className="btn ghost small" disabled title={t("common.unavailable")}>{t("common.delete")}</button></span>
            </div>
          ))}
          {!data.webhooks.length ? <EmptyState title={t("integrations.noWebhooks")} description={t("integrations.webhookDesc")} /> : null}
        </Panel>
      </div>
      <p className="hint">{t("integrations.scimHint")}</p>

      {confirmingToken ? (
        <ConfirmDialog
          title={`${t("integrations.revoke")} · ${confirmingToken.name}`}
          description={t("integrations.confirmRevoke", { name: confirmingToken.name })}
          requireText={confirmingToken.name}
          onClose={() => setConfirmToken(null)}
          onConfirm={() => removeScimToken(confirmingToken.id)}
        />
      ) : null}

      {addingToken ? (
        <Modal title={t("integrations.createScimToken")} onClose={() => setAddingToken(false)} footer={<PendingButton className="btn primary" form="token-form" pending={addingPending} disabled={!tokenName.trim()}>{t("common.create")}</PendingButton>}>
          <form id="token-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            if (!tokenName.trim()) return;
            const result = await addScimToken(tokenName.trim());
            if (!result.ok) return;
            setTokenName(""); setAddingToken(false);
          }}>
            <label className="full"><span>{t("common.name")}</span><input value={tokenName} onChange={(event) => setTokenName(event.target.value)} placeholder="hr-sync" autoFocus /></label>
          </form>
          <p className="hint">{t("integrations.tokenHint")}</p>
        </Modal>
      ) : null}

    </>
  );
}
