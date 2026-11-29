package handler

import "net/http"

// writeSSOSession 是 iam_sso Cookie 属性的唯一来源。
// ssoLogin 与 verifyMfa 都经此写入，避免 HttpOnly / SameSite / Secure / MaxAge 两处漂移。
func writeSSOSession(w http.ResponseWriter, req *http.Request, sessionID string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     ssoCookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   req.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})
}
