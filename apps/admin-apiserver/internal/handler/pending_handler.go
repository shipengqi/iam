package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// analyticsPending 是只读聚合的传输适配：租户上下文与失败码交给 service，
// 这里只解包 HTTP 并原样序列化，不参与待办口径。
func (r *Router) analyticsPending(c *gin.Context) {
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if r.pendingSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "pending service not configured", nil))
		return
	}
	items, err := r.pendingSvc.List(ctx)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": items, "count": len(items)})
}
