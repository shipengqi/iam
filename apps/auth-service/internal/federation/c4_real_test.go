package federation

import (
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"

	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/redis/go-redis/v9"
)

// TestC4RealDependencies 在真实 PostgreSQL + Redis 下验收 ADR-0010 指定边界：
// 不做隐式邮箱合并、来源命名空间稳定、JIT 显式开启、双向确认绑定、受控预置与解绑。
// 未配置 B1_REDIS_ADDR 时直接失败，不静默跳过。
func TestC4RealDependencies(t *testing.T) {
	gdb, _, tid, uid := dbtest.New(t)
	addr := os.Getenv("B1_REDIS_ADDR")
	if addr == "" {
		t.Fatal("B1_REDIS_ADDR is required for C4 real dependency verification")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("redis unavailable: %v", err)
	}
	t.Cleanup(func() {
		for _, pattern := range []string{"iam:federation:" + tid + ":*", "iam:sso:" + tid + ":*", "iam:sso-user:" + tid + ":" + uid} {
			keys, err := rdb.Keys(ctx, pattern).Result()
			if err != nil {
				t.Errorf("redis cleanup %s: %v", pattern, err)
				continue
			}
			for _, key := range keys {
				_ = rdb.Del(ctx, key).Err()
			}
		}
		_ = rdb.Close()
	})

	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tid).Updates(map[string]any{
		"auth_policy": `{"sso_enabled":true,"require_mfa":false}`, "status": domain.AccountActive,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Updates(map[string]any{
		"email": "victim-c4@example.com", "status": domain.AccountActive, "credential_version": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}

	f := newC1OIDCFixture(t, "c4-client", "c4-secret", "subject-c4", "access-c4", map[string]any{
		"sub": "subject-c4", "email": "victim-c4@example.com", "email_verified": false,
	})
	cfgJSON := func(issuer string, jit bool) string {
		return fmt.Sprintf(`{"jit_provisioning":%t,"link_by_email":true,"oidc":{"issuer":%q,"client_id":"c4-client","client_secret":"c4-secret"}}`, jit, issuer)
	}
	cfgA := cfgJSON(f.server.URL, false)
	provider := &domain.IdentityProvider{
		ID: "idp_c4_" + tid, TenantID: tid, Key: "corp", Type: "oidc",
		Name: "C4 OIDC", Config: cfgA, Status: "active",
	}
	if err := gdb.Create(provider).Error; err != nil {
		t.Fatalf("provider fixture: %v", err)
	}
	t.Cleanup(func() { _ = gdb.Where("tenant_id = ?", tid).Delete(&domain.Identity{}).Error })

	database := db.New(gdb)
	resolver := NewGormUserResolver(database)
	cfg, err := domain.ParseIdPConfig(cfgA)
	if err != nil {
		t.Fatal(err)
	}
	ident := func(subject, email string, verified bool) *domain.FederatedIdentity {
		return &domain.FederatedIdentity{
			Subject: subject, Email: email,
			Claims: map[string]string{"sub": subject, "email": email, "email_verified": fmt.Sprint(verified)},
		}
	}
	assertCount := func(model any, where string, args ...any) int64 {
		t.Helper()
		var n int64
		if err := gdb.Model(model).Where(where, args...).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("implicit email merge stays disabled", func(t *testing.T) {
		// 旧配置仍带 link_by_email=true；邮箱未验证且主体不同，不能关联既有账号。
		if _, err := resolver.ResolveSource(ctx, tid, "corp", "oidc",
			ident("different-subject", "victim-c4@example.com", false), cfg, StateData{}); !errors.Is(err, fedbinding.ErrIdentityNotFound) {
			t.Fatalf("unexpected resolution: %v", err)
		}
		// 已验证邮箱也不构成合并授权。
		if _, err := resolver.ResolveSource(ctx, tid, "corp", "oidc",
			ident("different-subject", "victim-c4@example.com", true), cfg, StateData{}); !errors.Is(err, fedbinding.ErrIdentityNotFound) {
			t.Fatalf("verified email took over account: %v", err)
		}
		if got := assertCount(&domain.Identity{}, "tenant_id = ? AND provider = ?", tid, "corp"); got != 0 {
			t.Fatalf("implicit link created %d bindings", got)
		}
	})

	t.Run("JIT off by default and explicit opt-in creates isolated account", func(t *testing.T) {
		if _, err := resolver.ResolveSource(ctx, tid, "corp", "oidc",
			ident("jit-subject", "jit-c4@example.com", false), cfg, StateData{}); !errors.Is(err, fedbinding.ErrIdentityNotFound) {
			t.Fatalf("JIT default must fail: %v", err)
		}
		jitCfg, err := domain.ParseIdPConfig(cfgJSON(f.server.URL, true))
		if err != nil {
			t.Fatal(err)
		}
		user, err := resolver.ResolveSource(ctx, tid, "corp", "oidc",
			ident("jit-subject", "jit-c4@example.com", false), jitCfg, StateData{})
		if err != nil {
			t.Fatalf("explicit JIT: %v", err)
		}
		if user.ID == uid {
			t.Fatal("JIT reused existing account by email")
		}
		if got := assertCount(&domain.UserOrg{}, "user_id = ?", user.ID); got != 0 {
			t.Fatalf("JIT joined %d organizations", got)
		}
		if got := assertCount(&domain.RoleBinding{}, "user_id = ?", user.ID); got != 0 {
			t.Fatalf("JIT granted %d roles", got)
		}
		var link domain.Identity
		if err := gdb.Where("tenant_id = ? AND user_id = ?", tid, user.ID).First(&link).Error; err != nil {
			t.Fatalf("JIT binding missing: %v", err)
		}
		if link.SourceNamespace != "oidc:"+f.server.URL {
			t.Fatalf("unexpected namespace %q", link.SourceNamespace)
		}
	})

	t.Run("source replacement does not inherit old subject", func(t *testing.T) {
		rotated, err := domain.ParseIdPConfig(cfgJSON(f.server.URL+"/rotated", true))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := resolver.ResolveSource(ctx, tid, "corp", "oidc",
			ident("jit-subject", "jit-c4@example.com", false), rotated, StateData{}); !errors.Is(err, fedbinding.ErrEmailInUse) {
			t.Fatalf("rotated issuer reused email: %v", err)
		}
	})

	t.Run("disabled account is not revived by binding or JIT", func(t *testing.T) {
		suspended := "u_suspended_" + tid
		if err := gdb.Create(&domain.User{
			ID: suspended, TenantID: tid, Username: suspended, Email: "suspended-c4@example.com",
			PasswordHash: "hash", Status: domain.AccountSuspended,
		}).Error; err != nil {
			t.Fatal(err)
		}
		src, err := sourceFrom("corp", "oidc", ident("suspended-subject", "", false), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := resolver.bindings.Prebind(ctx, tid, "u-admin", suspended, src, ident("suspended-subject", "", false)); !errors.Is(err, fedbinding.ErrAccountNotActive) {
			t.Fatalf("prebind revived disabled account: %v", err)
		}
		// 即使历史数据中存在绑定，停用账号也不能通过联邦登录恢复。
		if err := gdb.Create(&domain.Identity{
			ID: "id_c4_suspended", TenantID: tid, UserID: suspended, Provider: "corp",
			SourceNamespace: "oidc:" + f.server.URL, ExternalID: "suspended-subject",
			Status: fedbinding.IdentityActive, Metadata: "{}", CreatedAt: time.Now().UTC(),
		}).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := resolver.ResolveSource(ctx, tid, "corp", "oidc",
			ident("suspended-subject", "", false), cfg, StateData{}); !errors.Is(err, fedbinding.ErrAccountNotActive) {
			t.Fatalf("disabled account resolved: %v", err)
		}
		jitCfg, _ := domain.ParseIdPConfig(cfgJSON(f.server.URL, true))
		if _, err := resolver.ResolveSource(ctx, tid, "corp", "oidc",
			ident("new-subject", "suspended-c4@example.com", true), jitCfg, StateData{}); !errors.Is(err, fedbinding.ErrEmailInUse) {
			t.Fatalf("email of disabled account reused: %v", err)
		}
	})

	admission := tenantadmission.NewService(tenantadmission.NewGormTenantSource(database), os.Getenv("AUTH_REGION"), 0)
	issuer, err := sessionissue.New(admission, sso.NewRedisStore(rdb))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(NewGormProviderStore(database), NewRedisStateStore(rdb),
		resolver, issuer, "http://localhost:8080", nil, completiontest.New(usecase.NewGormUserStore(database).GetByID, admission))
	principal := LinkPrincipal{
		UserID: uid, CredentialVersion: 1, AuthTime: time.Now().UTC(),
		Methods: []string{"pwd", "otp"}, SessionID: "sess-c4",
	}

	t.Run("mutual confirmation link and state separation", func(t *testing.T) {
		if err := gdb.Model(&domain.IdentityProvider{}).Where("id = ?", provider.ID).Update("config", cfgA).Error; err != nil {
			t.Fatal(err)
		}
		begin, err := svc.BeginLink(ctx, tid, "corp", "/", principal)
		if err != nil {
			t.Fatalf("begin link: %v", err)
		}
		f.capture(begin.RedirectURL)
		state := begin.FormFields["state"]
		if state == "" {
			t.Fatal("link state missing")
		}
		// 登录 state 不能当作绑定 state 消费；这里直接写入一份登录 state，
		// 避免覆盖同一模拟 IdP 的单次 PKCE/challenge 状态。
		loginState := "login-purpose-" + state
		if err := svc.states.Save(ctx, tid, loginState, StateData{
			ProviderKey: "corp", Purpose: "login", StateID: loginState,
		}, time.Minute); err != nil {
			t.Fatal(err)
		}
		if _, _, err := svc.LinkCallback(ctx, tid, "corp", loginState,
			httptest.NewRequest("GET", "http://localhost/callback?code=code&state=x", nil)); !errors.Is(err, ErrStateInvalid) {
			t.Fatalf("login state accepted as link: %v", err)
		}
		req := httptest.NewRequest("GET", "http://localhost/link/callback?code=code&state="+state, nil)
		user, _, err := svc.LinkCallback(ctx, tid, "corp", state, req)
		if err != nil || user.ID != uid {
			t.Fatalf("link callback: %+v %v", user, err)
		}
		var link domain.Identity
		if err := gdb.Where("tenant_id = ? AND user_id = ? AND provider = ?", tid, uid, "corp").First(&link).Error; err != nil {
			t.Fatalf("link row missing: %v", err)
		}
		md, err := fedbinding.DecodeMetadata(link.Metadata)
		if err != nil {
			t.Fatal(err)
		}
		if md.BindingMethod != fedbinding.MethodSelfService || md.CredentialVersion != 1 ||
			md.StateFingerprint == "" || md.NonceFingerprint == "" {
			t.Fatalf("binding evidence missing: %+v", md)
		}
		// 同一 subject 不能自助绑到另一个账号。
		other := "u_other_" + tid
		if err := gdb.Create(&domain.User{
			ID: other, TenantID: tid, Username: other, Email: "other-c4@example.com",
			PasswordHash: "hash", Status: domain.AccountActive,
		}).Error; err != nil {
			t.Fatal(err)
		}
		otherPrincipal := principal
		otherPrincipal.UserID = other
		if err := resolver.BindSource(ctx, tid, other, "corp", "oidc",
			ident("subject-c4", "", false), cfg, StateData{StateID: "s2", Nonce: "n2"}, otherPrincipal); !errors.Is(err, ErrLinkConflict) {
			t.Fatalf("subject takeover: %v", err)
		}
		// 代际变化和过期认证都不能重新绑定。
		stale := principal
		stale.CredentialVersion = 2
		if err := resolver.BindSource(ctx, tid, uid, "corp", "oidc",
			ident("subject-c4", "", false), cfg, StateData{StateID: "s3"}, stale); !errors.Is(err, ErrCredentialStale) {
			t.Fatalf("stale generation accepted: %v", err)
		}
		old := principal
		old.AuthTime = time.Now().Add(-time.Hour)
		if err := resolver.BindSource(ctx, tid, uid, "corp", "oidc",
			ident("subject-c4", "", false), cfg, StateData{StateID: "s4"}, old); !errors.Is(err, ErrReauthentication) {
			t.Fatalf("stale authentication accepted: %v", err)
		}
	})

	t.Run("controlled prebind and last login method", func(t *testing.T) {
		if err := resolver.bindings.Prebind(ctx, tid, "", uid,
			fedbinding.Source{Namespace: "oidc:" + f.server.URL, ProviderKey: "corp", Subject: "admin-subject"},
			ident("admin-subject", "", false)); !errors.Is(err, fedbinding.ErrMappingDenied) {
			t.Fatalf("missing actor accepted: %v", err)
		}
		if err := resolver.PrebindSource(ctx, tid, "u-admin", uid, "corp", "oidc",
			ident("admin-subject", "", false), cfg); err != nil {
			t.Fatalf("prebind: %v", err)
		}
		if _, err := resolver.ResolveSource(ctx, tid, "corp", "oidc",
			ident("admin-subject", "", false), cfg, StateData{}); err != nil {
			t.Fatalf("prebound identity resolution: %v", err)
		}
		// 有本地密码时可解绑；只剩外部身份时不能解绑。
		namespace := "oidc:" + f.server.URL
		if err := svc.Unlink(ctx, tid, "corp", principal); err != nil {
			t.Fatalf("unlink with password: %v", err)
		}
		// 清理本账号其余绑定，只保留下一步创建的一条外部身份。
		if err := gdb.Model(&domain.Identity{}).Where("tenant_id = ? AND user_id = ?", tid, uid).
			Update("status", fedbinding.IdentityRevoked).Error; err != nil {
			t.Fatal(err)
		}
		if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Update("password_hash", "").Error; err != nil {
			t.Fatal(err)
		}
		if err := resolver.bindings.Prebind(ctx, tid, "u-admin", uid,
			fedbinding.Source{Namespace: namespace, ProviderKey: "corp", Subject: "last-subject"},
			ident("last-subject", "", false)); err != nil {
			t.Fatal(err)
		}
		err := resolver.UnbindSource(ctx, tid, uid, "corp", namespace, principal)
		if !errors.Is(err, ErrLastLoginMethod) {
			t.Fatalf("last login method removed: %v", err)
		}
		if _, err := resolver.ResolveSource(ctx, tid, "corp", "oidc",
			ident("subject-c4", "", false), cfg, StateData{}); !errors.Is(err, fedbinding.ErrIdentityNotFound) {
			t.Fatalf("revoked binding still resolves: %v", err)
		}
	})
}
