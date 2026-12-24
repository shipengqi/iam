package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/domainverify"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/netguard"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

const (
	DomainPending   = "pending"
	DomainVerified  = "verified"
	DomainExpired   = "expired"
	DomainSuspended = "suspended"

	domainChallengeTTL = 24 * time.Hour
	domainValidity     = 30 * 24 * time.Hour
	domainGrace        = 7 * 24 * time.Hour
)

// DomainVerificationResult 是应用自助端点与状态查询的 wire DTO。
type DomainVerificationResult struct {
	Status     string     `json:"status"`
	Challenge  string     `json:"challenge,omitempty"`
	ExpiresIn  int64      `json:"expires_in,omitempty"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

// VerifiedDomainReader 供 AppService 在登记 resource_audiences 时校验 host。
type VerifiedDomainReader interface {
	HasUsableHost(ctx context.Context, appID, host string) (bool, error)
}

// AppDomainService 持有域名验证流程与状态机。所有写操作都经仓储租户绑定。
type AppDomainService struct {
	repo      repository.VerifiedDomainRepository
	fetcher   domainverify.Fetcher
	now       func() time.Time
	challenge func() (string, error)
}

func NewAppDomainService(repo repository.VerifiedDomainRepository, fetcher domainverify.Fetcher) *AppDomainService {
	if repo == nil || fetcher == nil {
		panic("service: app domain dependencies are required")
	}
	return &AppDomainService{
		repo: repo, fetcher: fetcher,
		now: func() time.Time { return time.Now().UTC() },
		challenge: func() (string, error) {
			buf := make([]byte, 32)
			if _, err := rand.Read(buf); err != nil {
				return "", err
			}
			return base64.RawURLEncoding.EncodeToString(buf), nil
		},
	}
}

func domainError(message string) error {
	return response.NewAPIError(response.CodeValidation, message, nil)
}

func (s *AppDomainService) Start(ctx context.Context, appID, name string) (DomainVerificationResult, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !netguard.IsPublicDomain(name) {
		return DomainVerificationResult{}, domainError("domain must be a public lowercase HTTPS hostname")
	}
	now := s.now()
	// 若已存在未过期的 pending 挑战，幂等复用原挑战值，避免调用方按首次响应
	// 发布元数据后再次 POST /verify 时被覆盖成新随机串而永远校验失败。
	if existing, err := s.repo.Get(ctx, appID, name); err == nil && existing != nil &&
		existing.Status == DomainPending && existing.Challenge != "" &&
		existing.ExpiresAt != nil && now.Before(*existing.ExpiresAt) {
		remaining := int64(existing.ExpiresAt.Sub(now) / time.Second)
		if remaining < 1 {
			remaining = 1
		}
		return DomainVerificationResult{
			Status: DomainPending, Challenge: existing.Challenge, ExpiresIn: remaining,
		}, nil
	} else if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return DomainVerificationResult{}, err
	}
	challenge, err := s.challenge()
	if err != nil {
		return DomainVerificationResult{}, response.NewAPIError(response.CodeStateUnavailable, "challenge generation failed", nil)
	}
	expires := now.Add(domainChallengeTTL)
	row := domain.AppVerifiedDomain{
		ID: newID("vd"), TenantID: tenantFromContext(ctx), AppID: appID, Domain: name,
		Challenge: challenge, Status: DomainPending, ExpiresAt: &expires,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := s.repo.Save(ctx, row); err != nil {
		return DomainVerificationResult{}, err
	}
	return DomainVerificationResult{Status: DomainPending, Challenge: challenge, ExpiresIn: int64(domainChallengeTTL / time.Second)}, nil
}

func tenantFromContext(ctx context.Context) string {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return ""
	}
	return tenantID
}

// Complete 拉取一次 well-known 元数据并推进状态。挑战值错误、resource 不等、
// 地址不可信都只让验证失败，绝不写入 verified。
func (s *AppDomainService) Complete(ctx context.Context, appID, name string) (DomainVerificationResult, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !netguard.IsPublicDomain(name) {
		return DomainVerificationResult{}, domainError("domain must be a public lowercase HTTPS hostname")
	}
	row, err := s.repo.Get(ctx, appID, name)
	if err != nil {
		return DomainVerificationResult{}, mapNotFound(err, "domain verification not found")
	}
	now := s.now()
	due := row.ExpiresAt != nil && !now.Before(*row.ExpiresAt)
	reverify := (row.Status == DomainVerified || row.Status == DomainExpired) && due && row.Challenge != ""
	if row.Challenge == "" || (row.Status != DomainPending && !reverify) {
		return resultOf(row), nil
	}
	// pending 的挑战超过 24 小时必须重新申请；已验证记录进入复验时沿用同一挑战值。
	if row.Status == DomainPending && row.ExpiresAt != nil && now.After(*row.ExpiresAt) {
		return DomainVerificationResult{}, domainError("verification challenge expired; request a new one")
	}
	doc, err := s.fetcher.Fetch(ctx, name)
	if err != nil {
		slog.Warn("domain verification fetch failed", "app_id", appID, "domain", name, "error", err)
		return DomainVerificationResult{}, domainError("protected resource metadata could not be verified")
	}
	if err := domainverify.ValidateChallenge(doc, name, row.Challenge); err != nil {
		slog.Warn("domain verification challenge rejected", "app_id", appID, "domain", name, "error", err)
		return DomainVerificationResult{}, domainError("protected resource metadata did not echo the challenge")
	}
	verifiedAt := now
	expiresAt := now.Add(domainValidity)
	row.Status = DomainVerified
	row.VerifiedAt = &verifiedAt
	row.ExpiresAt = &expiresAt
	// 保留挑战值用于 30 天后的同域复验；它不是授权凭据，仅回显在公开元数据中。
	row.UpdatedAt = now
	if err := s.repo.Save(ctx, *row); err != nil {
		return DomainVerificationResult{}, err
	}
	return resultOf(row), nil
}

// Status 读取当前状态，并在读取时推进到期/宽限期状态。
func (s *AppDomainService) Status(ctx context.Context, appID, name string) (DomainVerificationResult, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !netguard.IsPublicDomain(name) {
		return DomainVerificationResult{}, domainError("domain must be a public lowercase HTTPS hostname")
	}
	row, err := s.repo.Get(ctx, appID, name)
	if err != nil {
		return DomainVerificationResult{}, mapNotFound(err, "domain verification not found")
	}
	now := s.now()
	changed := false
	if row.Status == DomainVerified && row.ExpiresAt != nil && !now.Before(*row.ExpiresAt) {
		row.Status = DomainExpired
		changed = true
	}
	if row.Status == DomainExpired && row.ExpiresAt != nil && now.After(row.ExpiresAt.Add(domainGrace)) {
		row.Status = DomainSuspended
		changed = true
	}
	if changed {
		row.UpdatedAt = now
		if err := s.repo.Save(ctx, *row); err != nil {
			return DomainVerificationResult{}, err
		}
	}
	return resultOf(row), nil
}

// HasUsableHost 是 AppService 注册 audience 时的 host 校验入口。
func (s *AppDomainService) HasUsableHost(ctx context.Context, appID, host string) (bool, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if !netguard.IsPublicDomain(host) {
		return false, nil
	}
	hosts, err := s.repo.UsableHosts(ctx, appID, s.now())
	if err != nil {
		return false, err
	}
	for _, item := range hosts {
		if strings.EqualFold(item, host) {
			return true, nil
		}
	}
	return false, nil
}

// ApplyLifecycle 推进到期状态并触发一次复验；复验失败时保留 expired 记录，
// 宽限期结束后不再允许新 audience 签发。
func (s *AppDomainService) ApplyLifecycle(ctx context.Context, limit int) error {
	now := s.now()
	due, err := s.repo.Due(ctx, now, limit)
	if err != nil {
		return err
	}
	if err := s.repo.Advance(ctx, now); err != nil {
		return err
	}
	for _, row := range due {
		// 到期后先落 expired；复验成功会直接回到 verified 并续期。
		rowCtx := domain.WithTenant(ctx, row.TenantID)
		if _, err := s.Complete(rowCtx, row.AppID, row.Domain); err != nil {
			slog.Warn("domain reverification failed", "app_id", row.AppID, "domain", row.Domain, "error", err)
		}
	}
	return nil
}

func resultOf(row *domain.AppVerifiedDomain) DomainVerificationResult {
	return DomainVerificationResult{
		Status: row.Status, VerifiedAt: row.VerifiedAt, ExpiresAt: row.ExpiresAt,
	}
}

var _ VerifiedDomainReader = (*AppDomainService)(nil)
