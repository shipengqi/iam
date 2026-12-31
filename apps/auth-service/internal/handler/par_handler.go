package handler

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/oauthauthorization"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

func (r *OIDCRouter) par(c *gin.Context) {
	w, req := c.Writer, c.Request
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := req.ParseForm(); err != nil {
		protocolFail(w, oidc.ProtocolError("invalid_request", "invalid form"))
		return
	}
	creds, err := parseFormClientAuth(req, req.PostForm, clientAuthOptions{rejectAssertion: true})
	if err != nil {
		protocolFail(w, err)
		return
	}
	tenant := c.Param("tenantID")
	if tenant == "" {
		tenant = strings.TrimSpace(req.PostForm.Get("tenant_id"))
	}
	if tenant == "" {
		tenant = r.surface.TenantID(req)
	}
	result, err := r.oauth.Push(req.Context(), oauthauthorization.PARInput{TenantID: tenant, ClientID: creds.ClientID, Method: creds.Method, Secret: creds.Secret, Params: req.PostForm})
	if err != nil {
		protocolFail(w, err)
		return
	}
	protocolJSON(w, http.StatusCreated, result)
}
