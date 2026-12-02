package federation

import (
	"errors"
	"testing"
	"time"
)

func TestRequireRecentAuthIsOneAuthority(t *testing.T) {
	now := time.Now().UTC()
	base := Evidence{
		CredentialVersion: 3, AuthTime: now.Add(-time.Minute),
		Methods: []string{"pwd", "otp"}, RequireRecentAuth: true,
	}
	if err := RequireRecentAuth(base); err != nil {
		t.Fatalf("fresh evidence rejected: %v", err)
	}

	cases := map[string]Evidence{
		"zero credential generation": {CredentialVersion: 0, AuthTime: base.AuthTime, Methods: base.Methods, RequireRecentAuth: true},
		"no verified factor":         {CredentialVersion: 3, AuthTime: base.AuthTime, RequireRecentAuth: true},
		"missing auth time":          {CredentialVersion: 3, Methods: base.Methods, RequireRecentAuth: true},
		"stale auth":                 {CredentialVersion: 3, AuthTime: now.Add(-MaxAuthAge-time.Second), Methods: base.Methods, RequireRecentAuth: true},
		"future auth":                {CredentialVersion: 3, AuthTime: now.Add(2 * time.Minute), Methods: base.Methods, RequireRecentAuth: true},
	}
	for name, ev := range cases {
		t.Run(name, func(t *testing.T) {
			if err := RequireRecentAuth(ev); !errors.Is(err, ErrReauthenticationRequired) {
				t.Fatalf("err = %v, want ErrReauthenticationRequired", err)
			}
		})
	}

	// 不要求近期认证的绑定（管理性映射）不因缺少证据而失败。
	relaxed := base
	relaxed.RequireRecentAuth = false
	relaxed.CredentialVersion = 0
	relaxed.AuthTime = time.Time{}
	relaxed.Methods = nil
	if err := RequireRecentAuth(relaxed); err != nil {
		t.Fatalf("policy-off evidence rejected: %v", err)
	}
}
