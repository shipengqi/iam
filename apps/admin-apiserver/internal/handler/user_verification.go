package handler

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func (r *Router) resendUserEmailVerification(c *gin.Context) {
	if err := r.userSvc.ResendEmailVerification(c.Request.Context(), c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.WriteJSON(c.Writer, http.StatusAccepted, response.Envelope{Success: true, Data: map[string]any{"queued": true}, Message: "accepted", Timestamp: time.Now().UTC().Format(time.RFC3339Nano)})
}

func (r *Router) markUserEmailVerified(c *gin.Context) {
	var in struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if _, err := r.userSvc.MarkEmailVerified(c.Request.Context(), c.Param("id"), in.Email); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	// The confirmation writes through the same User Account module but the
	// response is the authoritative member projection, like every other read.
	r.writeMember(c.Writer, c.Request.Context(), "/api/v1/users/:id", "get", c.Param("id"))
}
