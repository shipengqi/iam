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
	response.OK(w, view)
}

func (r *Router) writeMemberPage(w http.ResponseWriter, page *service.MemberPage) {
	response.OK(w, page)
}
