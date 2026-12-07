import { t } from "../i18n/index.ts";
// 概览
import { CollectionErrors, EmptyState, LoadingRows, OriginBadge, PageHead, Panel } from "../components";
import { useCollections, useConsole } from "../store";
import { overviewMetrics } from "../origins.ts";
import { formatInstant } from "../audit-time.ts";

export function OverviewPage() {
  const { data, origins, setPage, notify } = useConsole();
  const { loading, errors, retry } = useCollections(["audit", "users", "orgs", "apps", "activities", "pending"]);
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
                <div className="subtle">{t("overview.pendingEarliest", { time: formatInstant(item.occurredAt) })}</div>
              </div>
              <button
                className="btn small"
                onClick={() => item.page ? setPage(item.page) : notify(t("overview.opened", { item: item.text }), "info")}
              >
                {item.action}
              </button>
            </div>
          ))}
          {/* 读取失败时 origin 仍是 unavailable：那种情况下不能说「没有待办」。 */}
          {!loading && !data.pending.length ? (
            <EmptyState
              title={origins.pending === "live" ? t("overview.noPending") : t("overview.pendingUnavailable")}
              description={origins.pending === "live" ? t("overview.emptyPendingDesc") : t("overview.pendingUnavailableDesc")}
            />
          ) : null}
        </Panel>
        <Panel title={t("overview.recentActivity")} actions={<OriginBadge origin={origins.activities} />}>
          {data.activities.map((item) => (
            <div className="activity" key={item.id}>
              <i className={`status-dot ${item.tone}`} />
              <span className="text">{item.text}</span>
              <span className="mono small">{formatInstant(item.occurredAt)}</span>
            </div>
          ))}
          {!loading && !data.activities.length ? (
            <EmptyState title={t("overview.noActivity")} description={t("overview.emptyActivityDesc")} />
          ) : null}
          <div className="hint"><button className="btn ghost small" onClick={() => setPage("audit")}>{t("overview.viewAllAudit")}</button></div>
        </Panel>
      </div>
    </>
  );
}
