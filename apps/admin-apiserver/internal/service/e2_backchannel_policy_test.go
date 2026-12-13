package service_test

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
)

func backChannelInput(uri string) service.AppCreateInput {
	return service.AppCreateInput{
		Name: "rp", ClientID: "rpclient", ClientType: "public",
		RedirectURIs:         []string{"https://rp.example.test/cb"},
		BackChannelLogoutURI: uri,
	}
}

// CORE-16: the back-channel target is posted to by auth-service itself, so the
// browser loopback exception and in-network hosts must never be registrable
// there. Redirect keeps the development exception; registration must not
// inherit it for a server-to-server field.
func TestE2BackChannelRegistration(t *testing.T) {
	accepted := []string{
		"",
		"https://rp.example.test/backchannel",
		"https://rp.example.test:8443/backchannel?tenant=t1",
	}
	for _, uri := range accepted {
		if _, err := service.ValidateAppPolicy(backChannelInput(uri)); err != nil {
			t.Fatalf("valid back_channel_logout_uri %q rejected: %v", uri, err)
		}
	}

	rejected := []string{
		"http://rp.example.test/backchannel",
		"http://localhost:8080/backchannel",
		"https://localhost/backchannel",
		"http://127.0.0.1:9000/backchannel",
		"https://[::1]/backchannel",
		"https://[::ffff:127.0.0.1]/backchannel",
		"https://10.0.0.5/backchannel",
		"https://172.16.4.5/backchannel",
		"https://192.168.1.5/backchannel",
		"https://169.254.169.254/latest/meta-data",
		"https://rp.example.test/backchannel#",
		"https://rp.example.test/backchannel#frag",
		"https://rp.example.test/backchannel*",
	}
	for _, uri := range rejected {
		_, err := service.ValidateAppPolicy(backChannelInput(uri))
		if err == nil {
			t.Fatalf("unsafe back_channel_logout_uri %q accepted", uri)
		}
		if !strings.Contains(err.Error(), "back_channel_logout_uri") {
			t.Fatalf("error for %q should name the field: %v", uri, err)
		}
	}
}
