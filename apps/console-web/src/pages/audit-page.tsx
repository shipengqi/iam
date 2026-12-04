import { t } from "../i18n/index.ts";
// 审计日志
import { useMemo, useState } from "react";
import { EmptyState, PageHead, Panel, Status } from "../components";
import { useConsole } from "../store";
import { auditHeaders, formatInstant, inRange, type AuditRange } from "../audit-time.ts";

export function AuditPage() {
  const { data, origins } = useConsole();
  const [actor, setActor] = useState("");
  const [eventType, setEventType] = useState("all");
  const [range, setRange] = useState<AuditRange>("all");
  const [applied, setApplied] = useState<{ actor: string; eventType: string; range: AuditRange }>({ actor: "", eventType: "all", range: "all" });
  const filtered = useMemo(() => {
    const now = new Date();
    return data.audit.filter((event) => {
      const matchesActor = !applied.actor || event.actor.includes(applied.actor);
      const matchesType = applied.eventType === "all" || event.event.includes(applied.eventType);
      // 时间范围只由唯一 instant 事实判定，与展示串无关。
      const matchesRange = inRange(event.occurredAt, applied.range, now);
      return matchesActor && matchesType && matchesRange;
    });
  }, [data.audit, applied]);

  return (
    <>
      <PageHead title={t("nav.audit")} subtitle={t("audit.desc")} origin={origins.audit} actions={<button className="btn" disabled title={t("common.unavailable")}>{t("audit.exportUnavailable")}</button>} />
      <div className="toolbar" style={{ border: "1px solid var(--iam-line)", borderRadius: "var(--iam-radius)", background: "var(--iam-surface)", marginBottom: 12 }}>
        <select value={eventType} onChange={(event) => setEventType(event.target.value)} aria-label={t("audit.eventType")}>
          <option value="all">{t("audit.allEvents")}</option><option value={t("audit.loginEvent")}>{t("audit.loginEvent")}</option><option value={t("nav.roles")}>{t("nav.roles")}</option><option value={t("branding.publish")}>{t("branding.publish")}</option><option value={t("users.password")}>{t("users.password")}</option>
        </select>
        <select value={range} onChange={(event) => setRange(event.target.value as AuditRange)} aria-label={t("audit.timeRange")}>
          <option value="all">{t("audit.allTime")}</option><option value="today">{t("audit.today")}</option><option value="older">{t("audit.older")}</option>
        </select>
        <input type="search" value={actor} onChange={(event) => setActor(event.target.value)} placeholder={t("audit.actor")} aria-label={t("audit.actor")} />
        <button className="btn" onClick={() => setApplied({ actor, eventType, range })}>{t("audit.filter")}</button>
      </div>
      <Panel>
        <div className="row c5d head">{auditHeaders().map((label) => <span key={label}>{label}</span>)}</div>
        {filtered.map((event) => (
          <div className="row c5d" key={event.id}>
            <span className="mono">{formatInstant(event.occurredAt)}</span><span>{event.event}</span><span>{event.actor}</span>
            <span className="mono small">{event.ip}</span><span><Status value={event.result} /></span>
          </div>
        ))}
        {!filtered.length ? <EmptyState title={t("audit.noMatch")} description={t("audit.noMatchDesc")} /> : null}
      </Panel>
      <p className="hint">{t("audit.limitedHint")}</p>
    </>
  );
}
