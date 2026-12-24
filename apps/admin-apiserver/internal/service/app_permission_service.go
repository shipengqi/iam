package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 应用权限点目录的契约常量。
const (
	// MaxAppPermissionPoints 是单应用 active + deprecated 总量的技术上限。
	// 它不是安全策略（风险等级由应用自己声明），只防存储膨胀与同意页性能。
	MaxAppPermissionPoints = 1024

	AppPermissionRiskLow    = "low"
	AppPermissionRiskMedium = "medium"
	AppPermissionRiskHigh   = "high"

	AppPermissionStatusActive     = "active"
	AppPermissionStatusDeprecated = "deprecated"
)

// appPermissionCodePattern 是权限码的唯一格式来源：禁空白与控制字符，
// 禁通配——通配会让应用声明超出自身语义的能力。
var appPermissionCodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)

// reservedAppPermissionPrefixes 是 IAM 自己保留的命名空间。
// 应用声明这些前缀会被拒绝而不是静默接受：混进管理面命名空间会让
// 同意页与审计无法区分「谁声明的能力」。
var reservedAppPermissionPrefixes = []string{"iam:", "console:"}

// AppPermissionPointInput 是清单中的单个权限点。
type AppPermissionPointInput struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	RiskLevel   string `json:"risk_level,omitempty"`
}

// AppPermissionManifest 是全量替换的请求体。
type AppPermissionManifest struct {
	ManifestVersion string                    `json:"manifest_version"`
	Points          []AppPermissionPointInput `json:"points"`
}

// AppPermissionManifestResult 是对账用的响应：IAM 实际生效的目录状态。
type AppPermissionManifestResult struct {
	ManifestHash string   `json:"manifest_hash"`
	Version      int64    `json:"version"`
	Active       []string `json:"active"`
	Deprecated   []string `json:"deprecated"`
	Rejected     []string `json:"rejected"`
}

// AppPermissionService 拥有权限点目录的全部业务规则：
// 校验、清单哈希、全量替换与幂等判定。存储只负责原子落地。
type AppPermissionService struct {
	repo repository.AppPermissionRepository
	apps repository.AppRepository
	now  func() time.Time
}

func NewAppPermissionService(repo repository.AppPermissionRepository, apps repository.AppRepository) *AppPermissionService {
	return &AppPermissionService{repo: repo, apps: apps, now: func() time.Time { return time.Now().UTC() }}
}

// appPermissionApplyAttempts 是版本冲突后的重读重试上限。冲突只会来自同一
// 应用的并发提交，重读一次通常就能落到新的当前代次；超过上限说明调用方
// 的清单无法稳定落地，必须让客户端重试而不是假装成功。
const appPermissionApplyAttempts = 3

// Apply 落地一次全量替换。
//
// 幂等：清单哈希与当前代次一致时直接返回现状，不递增 version、不写审计——
// 应用重复提交同一份清单不应产生一条「变更」事实。
//
// 并发：读取当前目录与写入在同一写事务内核对代次（仓储返回
// ErrVersionConflict 时重读重试），因此「按哪一份目录算出增删集合」与
// 「最终写进哪一代」永远一致（ADMIN-19）。
func (s *AppPermissionService) Apply(ctx context.Context, appID string, in AppPermissionManifest) (*AppPermissionManifestResult, error) {
	if s == nil || s.repo == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "app permission repository not configured", nil)
	}
	points, rejected, err := validateAppPermissionManifest(in)
	if err != nil {
		return nil, err
	}
	hash, err := appPermissionManifestHash(points)
	if err != nil {
		return nil, response.NewAPIError(response.CodeInternal, "manifest encoding failed", nil)
	}
	for attempt := 0; attempt < appPermissionApplyAttempts; attempt++ {
		result, err := s.applyOnce(ctx, appID, in, points, rejected, hash)
		if errors.Is(err, repository.ErrVersionConflict) {
			continue
		}
		return result, err
	}
	return nil, response.NewAPIError(response.CodeConflict, "permission manifest changed concurrently; retry", nil)
}

// applyOnce 是一次「读取当前代次 → 计算增删 → CAS 写入」的完整尝试。
func (s *AppPermissionService) applyOnce(ctx context.Context, appID string, in AppPermissionManifest,
	points []AppPermissionPointInput, rejected []string, hash string) (*AppPermissionManifestResult, error) {
	currentHash, currentVersion, err := s.repo.Current(ctx, appID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if currentHash == hash && currentVersion > 0 {
		result, err := s.snapshot(ctx, appID)
		if err != nil {
			return nil, err
		}
		result.Rejected = rejected
		return result, nil
	}
	version := currentVersion + 1
	rows := make([]domain.AppPermissionPoint, 0, len(points))
	for _, point := range points {
		rows = append(rows, domain.AppPermissionPoint{
			ID:          NewID("apppt"),
			Code:        point.Code,
			Name:        point.Name,
			Description: point.Description,
			RiskLevel:   point.RiskLevel,
			Status:      AppPermissionStatusActive,
			CreatedAt:   now,
			UpdatedAt:   now,
		})
	}
	previous, err := s.repo.List(ctx, appID)
	if err != nil {
		return nil, err
	}
	// 上限覆盖 active + deprecated 历史总和：新清单提交的 active 与保留的 deprecated
	// 合并去重后不得超过 MaxAppPermissionPoints，防止反复换名造成表膨胀。
	distinctCodes := make(map[string]struct{}, len(points)+len(previous))
	for _, point := range points {
		distinctCodes[point.Code] = struct{}{}
	}
	for _, prev := range previous {
		distinctCodes[prev.Code] = struct{}{}
	}
	if len(distinctCodes) > MaxAppPermissionPoints {
		return nil, response.NewAPIError(response.CodeValidation,
			fmt.Sprintf("total permission points (active + deprecated) exceed limit %d", MaxAppPermissionPoints), nil)
	}
	audit := repository.AuditFact{
		Action:   "app.permission_points.apply",
		Resource: "app_permission_point",
		Details: map[string]any{
			"app_id":           appID,
			"manifest_hash":    hash,
			"manifest_version": strings.TrimSpace(in.ManifestVersion),
			"version":          version,
			"added":            diffCodes(previous, points, true),
			"removed":          diffCodes(previous, points, false),
			"rejected":         rejected,
		},
	}
	if err := s.repo.Apply(ctx, repository.AppPermissionApply{
		AppID:           appID,
		ManifestHash:    hash,
		ExpectedVersion: currentVersion,
		Version:         version,
		Points:          rows,
		Audit:           audit,
	}); err != nil {
		return nil, err
	}
	result, err := s.snapshot(ctx, appID)
	if err != nil {
		return nil, err
	}
	result.Rejected = rejected
	return result, nil
}

// snapshot 返回目录的当前状态（active / deprecated 全量）。
func (s *AppPermissionService) snapshot(ctx context.Context, appID string) (*AppPermissionManifestResult, error) {
	rows, err := s.repo.List(ctx, appID)
	if err != nil {
		return nil, err
	}
	result := &AppPermissionManifestResult{Active: []string{}, Deprecated: []string{}, Rejected: []string{}}
	for _, row := range rows {
		if row.Version > result.Version {
			result.Version = row.Version
			result.ManifestHash = row.ManifestHash
		}
		switch row.Status {
		case AppPermissionStatusDeprecated:
			result.Deprecated = append(result.Deprecated, row.Code)
		default:
			result.Active = append(result.Active, row.Code)
		}
	}
	sort.Strings(result.Active)
	sort.Strings(result.Deprecated)
	return result, nil
}

// List 返回目录现状，供管理面与应用对账使用。
func (s *AppPermissionService) List(ctx context.Context, appID string) (*AppPermissionManifestResult, error) {
	if s == nil || s.repo == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "app permission repository not configured", nil)
	}
	return s.snapshot(ctx, appID)
}

// validateAppPermissionManifest 校验清单并归一化风险等级。
//
// 两类失败的语义不同：
//   - 结构/格式/总量问题 → 422（整份清单不可信，一条都不落地）；
//   - 命中 IAM 保留命名空间 → 该条被 rejected，其余照常生效（应用能看见
//     自己哪条没登记，而不是整份清单被拒后毫无线索）。
func validateAppPermissionManifest(in AppPermissionManifest) ([]AppPermissionPointInput, []string, error) {
	invalid := func(msg string) error {
		return response.NewAPIError(response.CodeValidation, msg, nil)
	}
	if strings.TrimSpace(in.ManifestVersion) == "" {
		return nil, nil, invalid("manifest_version is required")
	}
	if len(in.Points) > MaxAppPermissionPoints {
		return nil, nil, invalid(fmt.Sprintf("too many permission points: %d > %d", len(in.Points), MaxAppPermissionPoints))
	}
	seen := make(map[string]bool, len(in.Points))
	accepted := make([]AppPermissionPointInput, 0, len(in.Points))
	rejected := []string{}
	for _, point := range in.Points {
		code := strings.TrimSpace(point.Code)
		if !appPermissionCodePattern.MatchString(code) {
			return nil, nil, invalid(fmt.Sprintf("invalid permission code %q", point.Code))
		}
		if seen[code] {
			return nil, nil, invalid(fmt.Sprintf("duplicate permission code %q", code))
		}
		seen[code] = true
		name := strings.TrimSpace(point.Name)
		if name == "" || len([]rune(name)) > 255 {
			return nil, nil, invalid(fmt.Sprintf("permission %q requires a name of at most 255 characters", code))
		}
		risk := strings.ToLower(strings.TrimSpace(point.RiskLevel))
		switch risk {
		case "":
			risk = AppPermissionRiskLow
		case AppPermissionRiskLow, AppPermissionRiskMedium, AppPermissionRiskHigh:
		default:
			return nil, nil, invalid(fmt.Sprintf("invalid risk_level %q for %q", point.RiskLevel, code))
		}
		description := strings.TrimSpace(point.Description)
		if len([]rune(description)) > 512 {
			return nil, nil, invalid(fmt.Sprintf("description too long for %q", code))
		}
		if isReservedAppPermissionCode(code) {
			rejected = append(rejected, code)
			continue
		}
		accepted = append(accepted, AppPermissionPointInput{
			Code: code, Name: name, Description: description, RiskLevel: risk,
		})
	}
	sort.Slice(accepted, func(i, j int) bool { return accepted[i].Code < accepted[j].Code })
	sort.Strings(rejected)
	return accepted, rejected, nil
}

// isReservedAppPermissionCode 判定权限码是否落在 IAM 保留命名空间。
func isReservedAppPermissionCode(code string) bool {
	for _, prefix := range reservedAppPermissionPrefixes {
		if strings.HasPrefix(code, prefix) {
			return true
		}
	}
	return false
}

// appPermissionManifestHash 是幂等判定的唯一依据：对排序后的规范化清单取
// SHA-256。排序让「顺序不同、内容相同」的重复提交命中同一代次。
func appPermissionManifestHash(points []AppPermissionPointInput) (string, error) {
	buf, err := json.Marshal(points)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:]), nil
}

// diffCodes 返回本次新增（added=true）或消失（added=false）的权限码，
// 供审计事件记录增删集合。
func diffCodes(previous []domain.AppPermissionPoint, next []AppPermissionPointInput, added bool) []string {
	prev := make(map[string]bool, len(previous))
	for _, row := range previous {
		if row.Status == AppPermissionStatusActive {
			prev[row.Code] = true
		}
	}
	nextSet := make(map[string]bool, len(next))
	for _, point := range next {
		nextSet[point.Code] = true
	}
	out := []string{}
	if added {
		for code := range nextSet {
			if !prev[code] {
				out = append(out, code)
			}
		}
	} else {
		for code := range prev {
			if !nextSet[code] {
				out = append(out, code)
			}
		}
	}
	sort.Strings(out)
	return out
}
