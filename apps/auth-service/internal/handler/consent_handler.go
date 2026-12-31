package handler

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/oauthauthorization"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type consentDecisionInput struct {
	Token    string `json:"token"`
	Approved bool   `json:"approved"`
	Scopes   string `json:"scopes"`
}

func (r *OIDCRouter) consentChallenge(c *gin.Context) {
	result, err := r.oauth.Challenge(c.Request.Context(), strings.TrimSpace(c.Query("token")), sessionToken(c.Request))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, result)
}
func consentWantsJSON(req *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(req.URL.Query().Get("format")), "json") || strings.Contains(strings.ToLower(req.Header.Get("Accept")), "application/json")
}
func (r *OIDCRouter) consentDecision(c *gin.Context) {
	var in consentDecisionInput
	if err := r.surface.DecodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	result, err := r.oauth.Decide(c.Request.Context(), oauthauthorization.ConsentInput{Token: in.Token, Approved: in.Approved, Scopes: in.Scopes, SessionToken: sessionToken(c.Request)})
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if consentWantsJSON(c.Request) {
		response.OK(c.Writer, map[string]any{"redirect_url": result.RedirectURL})
		return
	}
	http.Redirect(c.Writer, c.Request, result.RedirectURL, http.StatusFound)
}
