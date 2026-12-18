package handler

import (
	"context"
	"net/http"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// writeMember is the single read projection for every management endpoint that
// returns a User Account. It makes the response shape independent of which
// route performed the write, including markUserEmailVerified.
func (r *Router) writeMember(w http.ResponseWriter, ctx context.Context, routeID, userID string) {
	view, err := r.memberSvc.Get(ctx, routeID, userID)
	if err != nil {
		response.Fail(w, err)
		return
	}
	// 锁定状态属于租户级认证安全事实：仅 TenantWide 视图查询并返回（ADR-0001 / ADR-0015 / D1 §3）。
	if view.IsTenantWide() {
		locks, err := r.userSvc.LockoutStates(ctx, []string{view.ID})
		if err != nil {
			response.Fail(w, err)
			return
		}
		view.LockedUntil = locks[view.ID]
	}
	response.OK(w, view)
}

func (r *Router) writeMemberPage(w http.ResponseWriter, ctx context.Context, page *service.MemberPage) {
	if page.TenantWide {
		ids := make([]string, len(page.Items))
		for i := range page.Items {
			ids[i] = page.Items[i].ID
		}
		locks, err := r.userSvc.LockoutStates(ctx, ids)
		if err != nil {
			response.Fail(w, err)
			return
		}
		for i := range page.Items {
			page.Items[i].LockedUntil = locks[page.Items[i].ID]
		}
	}
	response.OK(w, page)
}
