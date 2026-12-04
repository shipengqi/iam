package handler

import (
	"context"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"net/http"
	"time"
)

// Expose verification state only on management reads; domain.User keeps it
// hidden from public authentication and protocol responses.
type managementUser struct {
	*domain.User
	LockedUntil     *time.Time `json:"locked_until"`
	EmailVerifiedAt *time.Time `json:"email_verified_at"`
}

func managementUsers(users []domain.User, locks map[string]*time.Time) []managementUser {
	views := make([]managementUser, 0, len(users))
	for i := range users {
		views = append(views, managementUser{User: &users[i], EmailVerifiedAt: users[i].EmailVerifiedAt, LockedUntil: locks[users[i].ID]})
	}
	return views
}

func (r *Router) writeUsers(w http.ResponseWriter, ctx context.Context, users []domain.User) {
	ids := make([]string, len(users))
	for i := range users {
		ids[i] = users[i].ID
	}
	locks, err := r.userSvc.LockoutStates(ctx, ids)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, managementUsers(users, locks))
}
func (r *Router) writeMemberPage(w http.ResponseWriter, ctx context.Context, page *service.MemberPage) {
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
	response.OK(w, page)
}
