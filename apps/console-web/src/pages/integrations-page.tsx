import { t } from "../i18n/index.ts";
// SCIM / Webhook 集成
import { useMemo, useState } from "react";
import { CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, OriginBadge, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, Status } from "../components";
import { ListHint, ListToolbar } from "../list-controls.tsx";
import { api } from "../api.ts";
import type { Webhook } from "../data.ts";
import { useCollections, useConsole } from "../store";
import { useWritePending } from "../write-pending.ts";

/** 订阅事件目录；值与后端 mq 事件常量一一对应。 */
const WEBHOOK_EVENTS = [
  { value: "*", label: "integrations.webhookEventAll" },
  { value: "user.changed", label: "integrations.webhookEventUser" },
  { value: "policy.changed", label: "integrations.webhookEventPolicy" },
  { value: "branding.changed", label: "integrations.webhookEventBranding" },
  { value: "domain.changed", label: "integrations.webhookEventPolicy" },
  { value: "jwks.rotated", label: "integrations.webhookEventJwks" },
  { value: "audit.logged", label: "integrations.webhookEventAudit" },
  { value: "notification.send", label: "integrations.webhookEventNotification" },
  { value: "webhook.deliver", label: "integrations.webhookEventTest" },
] as const;

/** 测试投递只对包含 webhook.deliver（或 *）的订阅有意义。 */
function canTestWebhook(hook: Webhook): boolean {
  return hook.status === "active" && (hook.events.includes("*") || hook.events.includes("webhook.deliver"));
}

/** 生成一次性签名密钥；只在创建表单中展示，后端不会回读明文。 */
function newWebhookSecret(): string {
  const bytes = new Uint8Array(24);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function validateWebhookForm(url: string, events: string[], secret: string): string | null {
  try {
    const parsed = new URL(url.trim());
    if (parsed.protocol !== "https:" || !parsed.hostname) return t("integrations.webhookUrlError");
  } catch {
    return t("integrations.webhookUrlError");
  }
  if (!events.length) return t("integrations.webhookEventsError");
  if (!secret.trim()) return t("integrations.webhookSecretError");
  return null;
}

export function IntegrationsPage() {
  const { data, origins, notify, addScimToken, removeScimToken, addWebhook, toggleWebhook, removeWebhook, testWebhook } = useConsole();
  const { loading, errors, retry } = useCollections(["scimTokens", "webhooks"]);
  const addingPending = useWritePending("SCIM_TOKEN_CREATE");
  const creatingWebhookPending = useWritePending("WEBHOOK_CREATE");
  const [addingToken, setAddingToken] = useState(false);
  const [confirmToken, setConfirmToken] = useState<string | null>(null);
  const [tokenName, setTokenName] = useState("");
  const [creatingWebhook, setCreatingWebhook] = useState(false);
  const [editingWebhook, setEditingWebhook] = useState<Webhook | null>(null);
  const [editWebhookForm, setEditWebhookForm] = useState({ url: "", secret: "", events: [] as string[] });
  const [editWebhookBusy, setEditWebhookBusy] = useState(false);
  const [deliveriesHook, setDeliveriesHook] = useState<Webhook | null>(null);
  const [deliveries, setDeliveries] = useState<Array<{ id: string; event_id: string; status: string; attempts: number; last_error?: string; created_at: string }>>([]);
  const [deliveriesLoading, setDeliveriesLoading] = useState(false);
  const [confirmWebhook, setConfirmWebhook] = useState<Webhook | null>(null);
  const [webhookFormError, setWebhookFormError] = useState<string | null>(null);
  const [webhookForm, setWebhookForm] = useState({ url: "", secret: "", events: ["user.changed"] as string[] });
  const [tokenSearch, setTokenSearch] = useState("");
  const [webhookSearch, setWebhookSearch] = useState("");
  const tokenQuery = tokenSearch.trim().toLocaleLowerCase();
  const webhookQuery = webhookSearch.trim().toLocaleLowerCase();
  const filteredTokens = useMemo(() => {
    if (!tokenQuery) return data.scimTokens;
    return data.scimTokens.filter((token) => [token.name, token.prefix, token.lastUsed]
      .some((value) => value.toLocaleLowerCase().includes(tokenQuery)));
  }, [data.scimTokens, tokenQuery]);
  const filteredWebhooks = useMemo(() => {
    if (!webhookQuery) return data.webhooks;
    return data.webhooks.filter((hook) => [hook.url, hook.events.join(", "), hook.status]
      .some((value) => value.toLocaleLowerCase().includes(webhookQuery)));
  }, [data.webhooks, webhookQuery]);
  const confirmingToken = data.scimTokens.find((token) => token.id === confirmToken) ?? null;

  function openWebhookForm() {
    setWebhookForm({ url: "", secret: newWebhookSecret(), events: ["user.changed"] });
    setWebhookFormError(null);
    setCreatingWebhook(true);
  }

  function toggleWebhookEvent(value: string) {
    setWebhookFormError(null);
    setWebhookForm((current) => {
      if (value === "*") {
        return { ...current, events: current.events.includes("*") ? [] : ["*"] };
      }
      const events = current.events.includes(value)
        ? current.events.filter((event) => event !== value)
        : [...current.events.filter((event) => event !== "*"), value];
      return { ...current, events };
    });
  }

  async function submitWebhook() {
    const invalid = validateWebhookForm(webhookForm.url, webhookForm.events, webhookForm.secret);
    if (invalid) {
      setWebhookFormError(invalid);
      return;
    }
    const result = await addWebhook({
      url: webhookForm.url.trim(),
      secret: webhookForm.secret.trim(),
      events: webhookForm.events,
      status: "active",
    });
    if (!result.ok) {
      setWebhookFormError(result.message);
      return;
    }
    setCreatingWebhook(false);
  }

  return (
    <>
      <PageHead title={t("nav.integrations")} subtitle={t("integrations.desc")} />
      <CollectionErrors errors={errors} retry={retry} />
      <div className="two-col">
        <Panel title="SCIM Token" subtitle={t("integrations.scimDesc")}
          actions={<><RefreshHint visible={loading} /><OriginBadge origin={origins.scimTokens} /><button className="btn primary" onClick={() => setAddingToken(true)}>{t("integrations.createToken")}</button></>}>
          <ListToolbar query={tokenSearch} onQuery={setTokenSearch} placeholder={t("integrations.searchPlaceholder")} />
          {tokenQuery && !loading ? (
            <ListHint>{t("list.loaded", { start: filteredTokens.length ? 1 : 0, end: filteredTokens.length, total: data.scimTokens.length })}</ListHint>
          ) : null}
          <div className="row c4 head"><span>{t("common.name")}</span><span>{t("identity.prefix")}</span><span>{t("integrations.lastUsed")}</span><span>{t("permissions.action")}</span></div>
          {loading ? <LoadingRows columns={4} /> : null}
          {!loading && filteredTokens.length ? (
            <div className="list-scroll">
              {filteredTokens.map((token) => (
                <div className="row c4" key={token.id}>
                  <span>{token.name}</span><span className="mono small">{token.prefix}</span><span className="mono small">{token.lastUsed || "—"}</span>
                  <button className="btn ghost small" onClick={() => setConfirmToken(token.id)}>{t("integrations.revoke")}</button>
                </div>
              ))}
            </div>
          ) : null}
          {!loading && !data.scimTokens.length ? <EmptyState title={t("integrations.noTokens")} description={t("integrations.tokenDesc")} /> : null}
          {!loading && data.scimTokens.length && !filteredTokens.length ? (
            <EmptyState title={t("list.noMatch")} description={t("list.noMatchDesc")} />
          ) : null}
        </Panel>
        <Panel title={t("integrations.webhook")} subtitle={t("integrations.hmacHint")}
          actions={<><RefreshHint visible={loading} /><OriginBadge origin={origins.webhooks} /><button className="btn primary" onClick={openWebhookForm}>{t("integrations.addWebhook")}</button></>}>
          <ListToolbar query={webhookSearch} onQuery={setWebhookSearch} placeholder={t("integrations.searchPlaceholder")} />
          {webhookQuery && !loading ? (
            <ListHint>{t("list.loaded", { start: filteredWebhooks.length ? 1 : 0, end: filteredWebhooks.length, total: data.webhooks.length })}</ListHint>
          ) : null}
          <div className="row c4 head"><span>{t("integrations.webhookUrl")}</span><span>{t("audit.event")}</span><span>{t("common.status")}</span><span>{t("permissions.action")}</span></div>
          {loading ? <LoadingRows columns={4} /> : null}
          {!loading && filteredWebhooks.length ? (
            <div className="list-scroll">
              {filteredWebhooks.map((item) => (
                <div className="row c4" key={item.id}>
                  <span className="mono small">{item.url}</span>
                  <span className="small">{item.events.length ? item.events.join(", ") : "—"}</span>
                  <span><Status value={item.status} /></span>
                  <span>
                    <PendingRegion target={item.id} className="head-actions">
                      <button
                        className="btn ghost small"
                        onClick={() => {
                          setDeliveriesHook(item);
                          setDeliveriesLoading(true);
                          setDeliveries([]);
                          void api.listWebhookDeliveries(item.id)
                            .then((res) => setDeliveries(res.items ?? []))
                            .catch((err) => notify(err instanceof Error ? err.message : "加载投递记录失败", "error"))
                            .finally(() => setDeliveriesLoading(false));
                        }}
                      >投递记录</button>
                      <button
                        className="btn ghost small"
                        onClick={() => {
                          setEditingWebhook(item);
                          setEditWebhookForm({ url: item.url, secret: "", events: [...item.events] });
                        }}
                      >{t("common.edit")}</button>
                      <button
                        className="btn ghost small"
                        disabled={!canTestWebhook(item)}
                        title={canTestWebhook(item) ? t("integrations.webhookTestHint") : t("integrations.webhookTestNeedsSubscription")}
                        onClick={() => void testWebhook(item.id)}
                      >{t("integrations.webhookTest")}</button>
                      <button className="btn ghost small" onClick={() => void toggleWebhook(item.id, item.status)}>{item.status === "active" ? t("common.disable") : t("common.enable")}</button>
                      <button className="btn ghost small" onClick={() => setConfirmWebhook(item)}>{t("common.delete")}</button>
                    </PendingRegion>
                  </span>
                </div>
              ))}
            </div>
          ) : null}
          {!loading && !data.webhooks.length ? (
            <EmptyState title={t("integrations.noWebhooks")} description={t("integrations.webhookDesc")} />
          ) : null}
          {!loading && data.webhooks.length && !filteredWebhooks.length ? (
            <EmptyState title={t("list.noMatch")} description={t("list.noMatchDesc")} />
          ) : null}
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

      {deliveriesHook ? (
        <Modal title={`Webhook 投递记录 · ${deliveriesHook.url}`} onClose={() => setDeliveriesHook(null)} footer={<button className="btn primary" onClick={() => setDeliveriesHook(null)}>{t("common.close")}</button>}>
          {deliveriesLoading ? <p className="small">{t("common.loading")}</p> : null}
          {!deliveriesLoading && deliveries.length === 0 ? <p className="subtle small">暂无投递记录。</p> : null}
          {!deliveriesLoading && deliveries.length > 0 ? (
            <div className="list-scroll" style={{ maxHeight: 320 }}>
              {deliveries.map((d) => (
                <div className="field-row" key={d.id}>
                  <span className="mono small">{d.event_id}</span>
                  <span className="small">{d.status} (尝试 {d.attempts} 次){d.last_error ? ` · ${d.last_error}` : ""}</span>
                </div>
              ))}
            </div>
          ) : null}
        </Modal>
      ) : null}

      {editingWebhook ? (
        <Modal title={`编辑 Webhook · ${editingWebhook.url}`} onClose={() => setEditingWebhook(null)} footer={<PendingButton className="btn primary" form="webhook-edit-form" pending={editWebhookBusy}>{t("common.save")}</PendingButton>}>
          <form id="webhook-edit-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            setEditWebhookBusy(true);
            try {
              await api.updateWebhookFull(editingWebhook.id, {
                url: editWebhookForm.url.trim(),
                events: editWebhookForm.events,
                ...(editWebhookForm.secret.trim() ? { secret: editWebhookForm.secret.trim() } : {}),
              });
              notify("Webhook 配置已更新", "info");
              setEditingWebhook(null);
              retry();
            } catch (err) {
              notify(err instanceof Error ? err.message : "更新 Webhook 失败", "error");
            } finally {
              setEditWebhookBusy(false);
            }
          }}>
            <label className="full"><span>{t("integrations.webhookUrl")}</span><input value={editWebhookForm.url} onChange={(e) => setEditWebhookForm({ ...editWebhookForm, url: e.target.value })} /></label>
            <label className="full"><span>新签名密钥（留空则保持原密钥）</span><input type="password" value={editWebhookForm.secret} onChange={(e) => setEditWebhookForm({ ...editWebhookForm, secret: e.target.value })} /></label>
            <label className="full"><span>事件（逗号分隔，如 user.changed, audit.*）</span><input value={editWebhookForm.events.join(", ")} onChange={(e) => setEditWebhookForm({ ...editWebhookForm, events: e.target.value.split(",").map((s) => s.trim()).filter(Boolean) })} /></label>
          </form>
        </Modal>
      ) : null}

      {confirmWebhook ? (
        <ConfirmDialog
          title={`${t("common.delete")} · ${confirmWebhook.url}`}
          description={t("integrations.confirmDeleteWebhook", { url: confirmWebhook.url })}
          requireText={confirmWebhook.url}
          onClose={() => setConfirmWebhook(null)}
          onConfirm={() => removeWebhook(confirmWebhook.id)}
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

      {creatingWebhook ? (
        <Modal title={t("integrations.createWebhook")} onClose={() => setCreatingWebhook(false)}
          footer={<PendingButton className="btn primary" form="webhook-form" pending={creatingWebhookPending}>{t("common.create")}</PendingButton>}>
          <form id="webhook-form" className="form-grid" onSubmit={(event) => { event.preventDefault(); void submitWebhook(); }}>
            <label className="full"><span>{t("integrations.webhookUrl")}</span>
              <input value={webhookForm.url} placeholder={t("integrations.webhookUrlPlaceholder")}
                onChange={(event) => { setWebhookFormError(null); setWebhookForm({ ...webhookForm, url: event.target.value }); }} autoFocus />
            </label>
            <label className="full"><span>{t("integrations.webhookSecret")}</span>
              <input className="mono" value={webhookForm.secret}
                onChange={(event) => { setWebhookFormError(null); setWebhookForm({ ...webhookForm, secret: event.target.value }); }} />
            </label>
            <p className="hint full">{t("integrations.webhookSecretHint")}</p>
            <div className="full">
              <span className="small subtle">{t("integrations.webhookEvents")}</span>
              <div className="policy-flags webhook-events">
                {WEBHOOK_EVENTS.map((option) => (
                  <label key={option.value}>
                    <input type="checkbox" checked={webhookForm.events.includes(option.value)} onChange={() => toggleWebhookEvent(option.value)} />
                    <span>{t(option.label)} <code className="mono small">{option.value}</code></span>
                  </label>
                ))}
              </div>
            </div>
            {webhookFormError ? <p className="policy-error full" role="alert">{webhookFormError}</p> : null}
          </form>
          <p className="hint">{t("integrations.webhookHint")}</p>
        </Modal>
      ) : null}
    </>
  );
}
