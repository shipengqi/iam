import { t } from "../i18n/index.ts";
// 审计日志：事件列表只读真实 AuditEvent；analytics 摘要单独呈现，绝不合成事件。
import { useEffect, useMemo, useRef, useState } from "react";
import { EmptyState, ErrorState, LoadingRows, PageHead, Panel, PendingButton, RefreshHint, Status } from "../components";
import { ListHint, ListToolbar } from "../list-controls.tsx";
import { api } from "../api.ts";
import { describeConsoleError, toConsoleError, type ConsoleError } from "../console-error.ts";
import { saveFile } from "../download.ts";
import { useCollections, useConsole } from "../store";
import type { AuditEvent } from "../data.ts";
import {
  AUDIT_FILTER_CODES, auditEventKey, auditHeaders, auditRangeQuery, filterAuditEvents,
  formatInstant, type AuditFilter, type AuditRange,
} from "../audit-time.ts";
import type { AuditEventType } from "../data.ts";

// 每页行数固定，列表容器由 CSS 限制高度；区分首次加载与「加载更多」，避免滚动区闪空。
const AUDIT_PAGE_SIZE = 50;

export function AuditPage() {
  const { data, origins } = useConsole();
  const { loading: summaryLoading } = useCollections(["audit"]);
  // 审计事件列表直接来自真实后端端点；overview 摘要仍由 console-read 提供。
  // 两者来源独立：端点失败时保留空列表，不伪造事件。
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [nextCursor, setNextCursor] = useState<number | null>(null);
  const [eventsLoading, setEventsLoading] = useState(true);
  const [moreLoading, setMoreLoading] = useState(false);
  const [eventsError, setEventsError] = useState<ConsoleError | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [actor, setActor] = useState("");
  const [eventType, setEventType] = useState<AuditEventType | "all">("all");
  const [range, setRange] = useState<AuditRange>("all");
  const [applied, setApplied] = useState<AuditFilter>({ actor: "", eventType: "all", range: "all" });
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<ConsoleError | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{ valid: boolean; sequence: number; head_hash: string; checkpoint_verified?: boolean; checkpoint_sequence?: number; checkpoint_hash?: string; reason?: string } | null>(null);
  const [verifyError, setVerifyError] = useState<ConsoleError | null>(null);
  const generationRef = useRef(0);
  const morePending = useRef(false);

  // actor 模糊匹配与 UTC 时间范围下推到服务端；事件类别依赖 auditTypeFromAction 的
  // 分类规则，后端没有等价谓词，仍在已加载行上做客户端筛选。
  const query = useMemo(() => ({
    actorLike: applied.actor,
    ...auditRangeQuery(applied.range),
  }), [applied]);

  useEffect(() => {
    const generation = ++generationRef.current;
    morePending.current = false;
    setMoreLoading(false);
    setEventsLoading(true);
    setEventsError(null);
    setEvents([]);
    setNextCursor(null);
    api.loadAuditEvents({ ...query, limit: AUDIT_PAGE_SIZE }).then((page) => {
      if (generation === generationRef.current) {
        setEvents(page.items);
        setNextCursor(page.nextCursor);
      }
    }).catch((reason: unknown) => {
      if (generation === generationRef.current) {
        // 失败时清空内容但保留可见错误态；不能用空列表冒充「没有审计事件」。
        setEvents([]);
        setNextCursor(null);
        setEventsError(toConsoleError(reason, "AUDIT_EVENTS.LOAD_FAILED"));
      }
    }).finally(() => { if (generation === generationRef.current) setEventsLoading(false); });
    return () => { generationRef.current++; };
  }, [query, reloadKey]);

  const filtered = useMemo(() => filterAuditEvents(events, applied), [events, applied]);
  const summary = data.overview;

  async function loadMore() {
    if (nextCursor === null || morePending.current || eventsLoading) return;
    const generation = generationRef.current;
    morePending.current = true;
    setMoreLoading(true);
    try {
      const page = await api.loadAuditEvents({ ...query, cursor: nextCursor, limit: AUDIT_PAGE_SIZE });
      if (generation !== generationRef.current) return;
      setEvents((previous) => [...previous, ...page.items]);
      setNextCursor(page.nextCursor);
    } catch (reason: unknown) {
      if (generation !== generationRef.current) return;
      setEventsError(toConsoleError(reason, "AUDIT_EVENTS.LOAD_FAILED"));
    } finally {
      if (generation === generationRef.current) {
        morePending.current = false;
        setMoreLoading(false);
      }
    }
  }

  // 导出走服务端全量（不止已加载的 50 行），过滤条件与列表同一份 applied：
  // actor 模糊匹配 + UTC 时间范围；事件类别只在已加载行上筛选，不参与导出。
  async function exportCsv() {
    if (exporting) return;
    setExporting(true);
    setExportError(null);
    try {
      const file = await api.exportAuditLogs(query);
      saveFile(file.filename, file.blob);
    } catch (reason: unknown) {
      setExportError(toConsoleError(reason, "AUDIT_EXPORT.FAILED"));
    } finally {
      setExporting(false);
    }
  }

  async function verifyChain() {
    if (verifying) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      setVerifyResult(await api.verifyAuditChain());
    } catch (reason: unknown) {
      setVerifyResult(null);
      setVerifyError(toConsoleError(reason, "AUDIT_VERIFY.FAILED"));
    } finally {
      setVerifying(false);
    }
  }

  return (
    <>
      <PageHead title={t("nav.audit")} subtitle={t("audit.desc")} origin={origins.audit} actions={<><RefreshHint visible={summaryLoading} /><PendingButton className="btn" onClick={() => void verifyChain()} pending={verifying} busyLabel="校验中…">校验审计链</PendingButton><PendingButton className="btn" onClick={() => void exportCsv()} pending={exporting} busyLabel={t("audit.exporting")}>{t("audit.export")}</PendingButton></>} />
      {exportError ? <p className="policy-error" role="alert">{describeConsoleError(exportError)}</p> : null}
      {verifyError ? <p className="policy-error" role="alert">{describeConsoleError(verifyError)}</p> : null}
      {verifyResult ? (
        <Panel title={verifyResult.valid ? "审计链完整性校验通过" : "审计链校验发现异常"}>
          <div className="panel-body">
            <div className="field-row"><span>状态</span><span>{verifyResult.valid ? "有效 (Valid)" : `无效：${verifyResult.reason || "链校验失败"}`}</span></div>
            <div className="field-row"><span>链尾序列号</span><span className="mono">{verifyResult.sequence}</span></div>
            <div className="field-row"><span>链尾哈希</span><span className="mono small">{verifyResult.head_hash || "—"}</span></div>
            <div className="field-row"><span>检查点签名</span><span>{verifyResult.checkpoint_verified ? "已验证" : "尚无检查点"}</span></div>
            {verifyResult.checkpoint_verified ? (
              <>
                <div className="field-row"><span>检查点序列号</span><span className="mono">{verifyResult.checkpoint_sequence ?? "—"}</span></div>
                <div className="field-row"><span>检查点哈希</span><span className="mono small">{verifyResult.checkpoint_hash || "—"}</span></div>
              </>
            ) : null}
          </div>
        </Panel>
      ) : null}
      <Panel title={t("audit.summary")}>
        <div className="metrics">
          <div className="metric"><span>{t("audit.summaryTotal")}</span><b className="mono">{summary ? summary.auditTotal : "—"}</b></div>
          <div className="metric"><span>{t("audit.summarySuccess")}</span><b className="mono">{summary ? summary.auditSuccess : "—"}</b></div>
          <div className="metric"><span>{t("audit.summaryFailure")}</span><b className="mono">{summary ? summary.auditFailure : "—"}</b></div>
        </div>
        {summary && summary.trends.length ? (
          <div style={{ marginTop: 12 }}>
            <div className="subtle trend-title">{t("audit.trend")}</div>
            {summary.trends.map((trend) => (
              <div className="card-line" key={trend.date}>
                <span>{trend.date}</span><b className="mono">{trend.events}</b>
              </div>
            ))}
          </div>
        ) : null}
      </Panel>
      <ListToolbar query={actor} onQuery={setActor} placeholder={t("audit.actor")}>
        <select value={eventType} onChange={(event) => setEventType(event.target.value as AuditEventType | "all")} aria-label={t("audit.eventType")}>
          <option value="all">{t("audit.allEvents")}</option>
          {AUDIT_FILTER_CODES.map((code) => <option value={code} key={code}>{t(auditEventKey(code))}</option>)}
        </select>
        <select value={range} onChange={(event) => setRange(event.target.value as AuditRange)} aria-label={t("audit.timeRange")}>
          <option value="all">{t("audit.allTime")}</option><option value="today">{t("audit.today")}</option><option value="older">{t("audit.older")}</option>
        </select>
        <button className="btn" onClick={() => setApplied({ actor: actor.trim(), eventType, range })}>{t("audit.filter")}</button>
      </ListToolbar>
      <Panel>
        {eventsError ? (
          <ErrorState
            description={describeConsoleError(eventsError)}
            onRetry={() => setReloadKey((key) => key + 1)}
          />
        ) : (
          <>
            <div className="list-scroll audit-list-scroll" role="region" aria-label={t("audit.listAria")}>
              <div className="row c5d head">{auditHeaders().map((label) => <span key={label}>{label}</span>)}</div>
              {eventsLoading ? <LoadingRows columns={5} /> : null}
              {!eventsLoading ? filtered.map((event) => (
                <div className="row c5d" key={event.id}>
                  <span className="mono">{formatInstant(event.occurredAt)}</span>
                  <span>
                    {t(auditEventKey(event.event))}
                    {event.action ? <span className="audit-action mono">{event.action}</span> : null}
                  </span>
                  <span>{event.actor}</span>
                  <span className="mono small">{event.ip}</span><span><Status value={event.result} /></span>
                </div>
              )) : null}
              {!eventsLoading && !filtered.length ? (
                <EmptyState
                  title={events.length ? t("audit.noMatch") : t("audit.noEventsAvailable")}
                  description={events.length ? t("audit.noMatchDesc") : t("audit.limitedHint")}
                />
              ) : null}
            </div>
            <div className="list-footer">
              <span className="subtle small">{t("audit.loadedCount", { count: filtered.length })}</span>
              <ListHint>{t("audit.listHint")}</ListHint>
              {nextCursor !== null ? (
                <button className="btn" onClick={loadMore} disabled={moreLoading || eventsLoading}>
                  {moreLoading ? t("audit.loadingMore") : t("audit.loadMore")}
                </button>
              ) : null}
            </div>
          </>
        )}
      </Panel>
      <p className="hint">{t("audit.listHint")}</p>
    </>
  );
}
