package oidc_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
)

// generationChecker 复刻 credentialstate.Store 的判定语义：账号不存在是业务结果，
// 代际不一致同样是业务结果。机器主体的 subject 是 service account id，在 users 表
// 里永远不存在，所以「拿它去查用户代际」必然失败——这正是 AUTH-03 的根因。
type generationChecker struct {
	// versions 是已知账号的代际；不在此表内等价于账号不存在。
	versions map[string]int64
	calls    []string
}

func (c *generationChecker) Check(_ context.Context, _, userID string, version int64) error {
	c.calls = append(c.calls, userID)
	want, ok := c.versions[userID]
	if !ok {
		return credentialstate.ErrAccountNotFound
	}
	if want != version {
		return credentialstate.ErrInvalid
	}
	return nil
}

func (c *generationChecker) consulted(userID string) int {
	n := 0
	for _, id := range c.calls {
		if id == userID {
			n++
		}
	}
	return n
}

// permissiveChecker 只让门禁通过代际这一关，用来单独隔离 grant 推导是否正确。
type permissiveChecker struct{}

func (permissiveChecker) Check(context.Context, string, string, int64) error { return nil }

// grantClients 让同一 client 的登记 grant 在签发后可变，用来证明验签用的是
// 从 token 推导出的 grant，而不是写死的默认值。
type grantClients struct{ grants []string }

func (g *grantClients) GetByClientID(_ context.Context, tenantID, clientID string) (*oidc.Client, error) {
	hash, _ := passwordhash.Default().Hash("sa.secret")
	return &oidc.Client{
		TenantID: tenantID, ClientID: clientID, Status: "active",
		ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: g.grants, Scopes: []string{"billing.read"},
		ResourceAudiences: []string{oidc.UserinfoAudience},
		ServiceAccountID:  "svc_0000000000000000000000000000",
		SecretHash:        hash,
	}, nil
}

func newStrictKeys(t *testing.T, checker credentialstate.Checker, clients oidc.ClientReader) *oidc.KeyManager {
	t.Helper()
	// NewGate 是生产装配：checker、client 策略、撤销读取三者齐备，缺一即拒绝。
	km := oidc.NewKeyManager("https://auth.example.com",
		oidc.NewGate(checker, clients, oidc.NewMemoryRevocationStore(), ""))
	if _, err := km.GenerateKey("t1"); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return km
}

func serviceAccountContext() context.Context {
	return oidc.WithClientAuthentication(context.Background(), "t1", "sa", "client_secret_basic", "sa.secret")
}

// TestVerifyAcceptsClientCredentialsTokenWithProductionGate 是 AUTH-03 的回归用例。
// 机器 token 的 subject 不在 users 表内，验签时门禁不得把它当用户去查凭据代际；
// 同时 grant 必须是 client_credentials，否则只登记了该 grant 的 client 会被拒。
func TestVerifyAcceptsClientCredentialsTokenWithProductionGate(t *testing.T) {
	const serviceAccount = "svc_0000000000000000000000000000"
	checker := &generationChecker{versions: map[string]int64{}}
	clients := &grantClients{grants: []string{"client_credentials"}}
	km := newStrictKeys(t, checker, clients)
	flow := oidc.NewFlow(nil, nil, km, tenantadmission.NewStubAdmission(), clients)

	tokens, err := flow.ClientCredentials(serviceAccountContext(), "t1", "sa", "billing.read", oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("client credentials: %v", err)
	}
	claims, err := km.VerifyToken(context.Background(), tokens.AccessToken)
	if err != nil {
		t.Fatalf("machine token must verify under the production gate: %v", err)
	}
	if claims.ActorType != credentialgate.ActorService || claims.Subject != serviceAccount {
		t.Fatalf("actor=%q subject=%q", claims.ActorType, claims.Subject)
	}
	if n := checker.consulted(serviceAccount); n != 0 {
		t.Fatalf("user credential generation must not be consulted for a service account, got %d calls", n)
	}
	// 服务端自省/资源端鉴权走同一验签路径，也必须给出同样的结论。
	if _, err := km.VerifyAccessToken(context.Background(), tokens.AccessToken, oidc.UserinfoAudience); err != nil {
		t.Fatalf("audience-scoped verify: %v", err)
	}
}

// TestVerifyDerivesClientCredentialsGrant 单独隔离 grant 推导：签发后把 client 的
// 登记 grant 换掉，验签必须按 client_credentials 判定并拒绝。若验签写死
// authorization_code，这里会错误地放行。
func TestVerifyDerivesClientCredentialsGrant(t *testing.T) {
	clients := &grantClients{grants: []string{"client_credentials"}}
	km := newStrictKeys(t, permissiveChecker{}, clients)
	flow := oidc.NewFlow(nil, nil, km, tenantadmission.NewStubAdmission(), clients)

	tokens, err := flow.ClientCredentials(serviceAccountContext(), "t1", "sa", "billing.read", oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("client credentials: %v", err)
	}
	clients.grants = []string{"authorization_code"}
	if _, err := km.VerifyToken(context.Background(), tokens.AccessToken); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("token of a client no longer allowed client_credentials must be rejected, got %v", err)
	}
}

// TestVerifyStillChecksCredentialGenerationForUserTokens 证明修复没有放宽用户路径：
// 用户 token 仍然按 credential_version 判定，代际被递增后同一 token 立即失效。
func TestVerifyStillChecksCredentialGenerationForUserTokens(t *testing.T) {
	checker := &generationChecker{versions: map[string]int64{"u1": 3}}
	clients := &grantClients{grants: []string{"client_credentials", "authorization_code"}}
	km := newStrictKeys(t, checker, clients)

	token, err := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t1", ClientID: "sa", Scope: "billing.read",
		Audience: oidc.UserinfoAudience, CredentialVersion: 3,
	}, time.Minute)
	if err != nil {
		t.Fatalf("sign user token: %v", err)
	}
	if _, err := km.VerifyToken(context.Background(), token); err != nil {
		t.Fatalf("current generation must verify: %v", err)
	}
	checker.versions["u1"] = 4
	if _, err := km.VerifyToken(context.Background(), token); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("stale generation must be rejected, got %v", err)
	}
}
