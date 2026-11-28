package domain

import "time"

// AnalyticsOverview 是租户运营概览，所有数据均来自本租户的持久化数据。
type AnalyticsOverview struct {
	TenantID    string                 `json:"tenant_id"`
	WindowDays  int                    `json:"window_days"`
	Users       AnalyticsUserStats     `json:"users"`
	Identity    AnalyticsIdentityStats `json:"identity"`
	Audit       AnalyticsAuditStats    `json:"audit"`
	Trends      []AnalyticsDailyPoint  `json:"trends"`
	TopActions  []AnalyticsActionCount `json:"top_actions"`
	GeneratedAt time.Time              `json:"generated_at"`
}

type AnalyticsUserStats struct {
	Total        int64 `json:"total"`
	Active       int64 `json:"active"`
	MFAEnabled   int64 `json:"mfa_enabled"`
	PasskeyUsers int64 `json:"passkey_users"`
}

type AnalyticsIdentityStats struct {
	ByProvider       map[string]int64 `json:"by_provider"`
	SCIMTokensActive int64            `json:"scim_tokens_active"`
}

type AnalyticsAuditStats struct {
	Total        int64 `json:"total"`
	Success      int64 `json:"success"`
	Failure      int64 `json:"failure"`
	LoginSuccess int64 `json:"login_success"`
	LoginFailure int64 `json:"login_failure"`
}

type AnalyticsDailyPoint struct {
	Date     string `json:"date"`
	Events   int64  `json:"events"`
	Logins   int64  `json:"logins"`
	Failures int64  `json:"failures"`
}

type AnalyticsActionCount struct {
	Action string `json:"action"`
	Count  int64  `json:"count"`
}
