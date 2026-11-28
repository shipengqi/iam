package handler

import (
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func (r *Router) analyticsOverview(c *gin.Context) {
	if r.analyticsSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "analytics service not configured", nil))
		return
	}
	days, _ := strconv.Atoi(c.Query("days"))
	overview, err := r.analyticsSvc.Overview(c.Request.Context(), days)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, overview)
}
