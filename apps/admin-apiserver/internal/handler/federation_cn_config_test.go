package handler_test

import (
	"net/http"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/secret"
)

func TestChineseSocialProviderConfigValidation(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	router, idps, _ := newFederationConfigRouter(t)

	cases := []struct {
		key    string
		body   string
		status int
	}{
		{
			key:    "wechat-mp",
			body:   `{"key":"wechat-mp","type":"wechat_mp","config":{"jit_provisioning":true,"wechat_mp":{"app_id":"wx1","app_secret":"s1"}}}`,
			status: http.StatusCreated,
		},
		{
			key:    "wechat-mp-bad",
			body:   `{"key":"wechat-mp-bad","type":"wechat_mp","config":{"wechat_mp":{"app_id":"wx1"}}}`,
			status: http.StatusBadRequest,
		},
		{
			key:    "wechat-web",
			body:   `{"key":"wechat-web","type":"wechat_web","config":{"wechat_web":{"app_id":"wx2","app_secret":"s2"}}}`,
			status: http.StatusCreated,
		},
		{
			key:    "alipay",
			body:   `{"key":"alipay","type":"alipay","config":{"alipay":{"app_id":"ali1","private_key":"PRIVATE-KEY","alipay_public_key":"PUBLIC-KEY","sandbox":true}}}`,
			status: http.StatusCreated,
		},
		{
			key:    "alipay-no-key",
			body:   `{"key":"alipay-no-key","type":"alipay","config":{"alipay":{"app_id":"ali1","private_key":"PRIVATE-KEY"}}}`,
			status: http.StatusBadRequest,
		},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			w := federationRequest(router, http.MethodPost, "/api/v1/identity-providers", tc.body)
			if w.Code != tc.status {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.status, w.Body.String())
			}
			if tc.status == http.StatusCreated && idps.providers[tc.key] == nil {
				t.Fatal("provider was not stored")
			}
		})
	}
}
