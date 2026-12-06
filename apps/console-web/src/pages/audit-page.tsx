import { t } from "../i18n/index.ts";
// 审计日志：事件列表只读真实 AuditEvent；analytics 摘要单独呈现，绝不合成事件。
import { useEffect, useMemo, useState } from "react";
import { EmptyState, ErrorState, LoadingRows, PageHead, Panel, RefreshHint, Status } from "../components";
import { api } from "../api.ts";
import { describeConsoleError, toConsoleError, type ConsoleError } from "../console-error.ts";
import { useCollections, useConsole } from "../store";
import type { AuditEvent } from "../data.ts";
import {
  AUDIT_FILTER_CODES, auditEventKey, auditHeaders, filterAuditEvents,
  formatInstant, type AuditFilter, type AuditRange,
} from "../audit-time.ts";
import type { AuditEventType } from "../data.ts";

export function AuditPage() {
  const { data, origins } = useConsole();
  const { loading: summaryLoading } = useCollections(["audit"]);
  // 审计事件列表直接来自真实后端端点；overview 摘要仍由 console-read 提供。
  // 两者来源独立：端点失败时保留空列表，不伪造事件。
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [eventsLoading, setEventsLoading] = useState(true);
  const [eventsError, setEventsError] = useState<ConsoleError | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  useEffect(() => {
    let cancelled = false;
    setEventsLoading(true);
    setEventsError(null);
    api.loadAuditEvents().then((rows) => {
      if (!cancelled) setEvents(rows);
    }).catch((reason: unknown) => {
      if (!cancelled) {
        // 失败时清空内容但保留可见错误态；不能用空列表冒充「没有审计事件」。
        setEvents([]);
        setEventsError(toConsoleError(reason, "AUDIT_EVENTS.LOAD_FAILED"));
      }
    }).finally(() => { if (!cancelled) setEventsLoading(false); });
    return () => { cancelled = true; };
  }, [reloadKey]);
  const [actor, setActor] = useState("");
  const [eventType, setEventType] = useState<AuditEventType | "all">("all");
  const [range, setRange] = useState<AuditRange>("all");
  const [applied, setApplied] = useState<AuditFilter>({ actor: "", eventType: "all", range: "all" });
  const filtered = useMemo(() => filterAuditEvents(events, applied), [events, applied]);
  const summary = data.overview;

  return (
    <>
      <PageHead title={t("nav.audit")} subtitle={t("audit.desc")} origin={origins.audit} actions={<><RefreshHint visible={summaryLoading} /><button className="btn" disabled title={t("common.unavailable")}>{t("audit.exportUnavailable")}</button></>} />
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
      <div className="toolbar" style={{ border: "1px solid var(--iam-line)", borderRadius: "var(--iam-radius)", background: "var(--iam-surface)", margin: "12px 0" }}>
        <select value={eventType} onChange={(event) => setEventType(event.target.value as AuditEventType | "all")} aria-label={t("audit.eventType")}>
          <option value="all">{t("audit.allEvents")}</option>
          {AUDIT_FILTER_CODES.map((code) => <option value={code} key={code}>{t(auditEventKey(code))}</option>)}
        </select>
        <select value={range} onChange={(event) => setRange(event.target.value as AuditRange)} aria-label={t("audit.timeRange")}>
          <option value="all">{t("audit.allTime")}</option><option value="today">{t("audit.today")}</option><option value="older">{t("audit.older")}</option>
        </select>
        <input type="search" value={actor} onChange={(event) => setActor(event.target.value)} placeholder={t("audit.actor")} aria-label={t("audit.actor")} />
        <button className="btn" onClick={() => setApplied({ actor, eventType, range })}>{t("audit.filter")}</button>
      </div>
      <Panel>
        {eventsError ? (
          <ErrorState
            description={describeConsoleError(eventsError)}
            onRetry={() => setReloadKey((key) => key + 1)}
          />
        ) : (
          <>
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
          </>
        )}
      </Panel>
      <p className="hint">{t("audit.limitedHint")}</p>
    </>
  );
}
