// Package brandresolve 是「租户品牌 + 应用覆盖」合并规则的唯一 owner。
// 公开端点与控制台预览都只拿这里产出的完整 tenantbranding.Config，
// 前端不做任何合并，也不接触 overlay 原始形态。
package brandresolve

import (
	"context"
	"errors"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/appbranding"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// Resolver 是公开端点与管理端预览共用的小接口。
type Resolver interface {
	// clientID 为空 → 纯租户品牌。
	Resolve(ctx context.Context, tenantID, clientID string) (tenantbranding.Config, error)
}

// AppSource 由装配方实现：按 (tenant, client_id) 取已发布 overlay。
type AppSource interface {
	PublishedByClientID(ctx context.Context, tenantID, clientID string) (appbranding.Overlay, bool, error)
}

type resolver struct {
	brands    tenantbranding.Reader
	appSource AppSource
}

// New 构造 resolver；两个依赖都必需，缺失属装配错误。
func New(brands tenantbranding.Reader, appSource AppSource) (Resolver, error) {
	if brands == nil || appSource == nil {
		return nil, errors.New("brandresolve: branding reader and app source are required")
	}
	return &resolver{brands: brands, appSource: appSource}, nil
}

func (r *resolver) Resolve(ctx context.Context, tenantID, clientID string) (tenantbranding.Config, error) {
	base, err := r.brands.Published(ctx, tenantID)
	if err != nil {
		return tenantbranding.Config{}, err
	}
	if strings.TrimSpace(clientID) == "" {
		return base, nil
	}
	overlay, ok, err := r.appSource.PublishedByClientID(ctx, tenantID, strings.TrimSpace(clientID))
	if err != nil {
		return tenantbranding.Config{}, err
	}
	if !ok || isEmptyOverlay(overlay) {
		return base, nil
	}
	return merge(base, overlay), nil
}

// isEmptyOverlay 判断稀疏覆盖是否什么都没设置；空 overlay 必须与 base 深比较相等。
func isEmptyOverlay(overlay appbranding.Overlay) bool {
	return overlay.ProductName == "" && overlay.LogoURL == "" && overlay.FaviconURL == "" &&
		overlay.PrimaryColor == "" && (overlay.Login == nil || len(overlay.Login.Copy) == 0)
}

// merge 只允许覆盖外观字段：租户事实（tenantId/organizationName/copyright/
// locale）与登录策略入口（showRegister/showForgotPassword）原样取自 base。
func merge(base tenantbranding.Config, overlay appbranding.Overlay) tenantbranding.Config {
	out := base
	if overlay.ProductName != "" {
		out.ProductName = overlay.ProductName
	}
	if overlay.LogoURL != "" {
		out.LogoURL = overlay.LogoURL
	}
	if overlay.FaviconURL != "" {
		out.FaviconURL = overlay.FaviconURL
	}
	if overlay.PrimaryColor != "" && tenantbranding.ValidPrimaryColor(overlay.PrimaryColor) {
		out.PrimaryColor = overlay.PrimaryColor
	}
	if overlay.Login != nil && len(overlay.Login.Copy) > 0 {
		out.Login = mergeLogin(base.Login, overlay.Login.Copy)
	}
	return out
}

// mergeLogin 逐 locale 逐字段合并：overlay 未出现的 locale 与字段保留 base，
// base 为 nil 时按 overlay 构造。flags 指针直接沿用 base，不做修改。
func mergeLogin(base *tenantbranding.LoginFlags, overlay map[string]tenantbranding.LoginCopy) *tenantbranding.LoginFlags {
	out := &tenantbranding.LoginFlags{}
	if base != nil {
		out.ShowRegister = base.ShowRegister
		out.ShowForgotPassword = base.ShowForgotPassword
	}
	out.Copy = make(map[string]tenantbranding.LoginCopy, len(overlay)+len(baseCopy(base)))
	for tag, entry := range baseCopy(base) {
		out.Copy[tag] = entry
	}
	for tag, entry := range overlay {
		merged := out.Copy[tag]
		if entry.Headline != "" {
			merged.Headline = entry.Headline
		}
		if entry.Desc != "" {
			merged.Desc = entry.Desc
		}
		if merged.Headline == "" && merged.Desc == "" {
			continue
		}
		out.Copy[tag] = merged
	}
	if len(out.Copy) == 0 {
		out.Copy = nil
	}
	if out.Copy == nil && out.ShowRegister == nil && out.ShowForgotPassword == nil {
		return nil
	}
	return out
}

func baseCopy(base *tenantbranding.LoginFlags) map[string]tenantbranding.LoginCopy {
	if base == nil {
		return nil
	}
	return base.Copy
}

var _ Resolver = (*resolver)(nil)
