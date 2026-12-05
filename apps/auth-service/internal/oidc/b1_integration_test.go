package oidc

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
	"net/url"
	"os"
	"testing"
	"time"
)

func TestB1OriginalGenerationCannotBeUpgraded(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	addr := os.Getenv("B1_REDIS_ADDR")
	if addr == "" {
		t.Fatal("B1_REDIS_ADDR is required with B1_DB_DSN")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatal("B1 Redis is unavailable")
	}
	checker := credentialstate.New(db.New(gdb))
	crypto := NewKeyManager("https://b1.example", NewTestGate(nil, nil, nil, ""))
	kid, err := crypto.GenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.ExportKey("", kid)
	if err != nil {
		t.Fatal(err)
	}
	one := onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts)
	codes := NewCodeStore(one)
	revocations := NewMemoryRevocationStore()
	clients := b1Clients{client: &Client{TenantID: tid, ClientID: "b1-client", Status: "active", ClientType: "public", TokenEndpointAuthMethod: "none", RedirectURIs: []string{"https://rp.example/cb"}, GrantTypes: []string{"authorization_code", "refresh_token"}, Scopes: []string{"openid", "profile"}, ResourceAudiences: []string{UserinfoAudience}}}
	gate := NewGate(checker, clients, revocations, UserinfoAudience)
	keys := NewKeyManager("https://b1.example", gate, UserinfoAudience)
	if err := keys.ImportKeys([]KeyRecord{key}); err != nil {
		t.Fatal(err)
	}
	refresh := NewVersionedRefreshStore(one, nil, gate, NewRedisCommitBackend(rdb))
	flow := NewFlow(codes, refresh, keys, tenantadmission.NewStubAdmission(), clients)
	ctx = WithClientAuthentication(ctx, tid, "b1-client", "none", "")
	sessions := sso.NewVersionedStore(sso.NewRedisStore(rdb), checker)
	cleanup := []string{}
	defer func() {
		if len(cleanup) > 0 {
			_ = rdb.Del(context.Background(), cleanup...).Err()
		}
	}()
	verifier, _ := GenerateCodeVerifier()
	request := AuthRequest{Scope: "openid profile", Resource: UserinfoAudience, TenantID: tid, ClientID: "b1-client", RedirectURI: "https://rp.example/cb", ResponseType: "code", CodeChallengeMethod: "S256", CodeChallenge: CodeChallenge(verifier), CredentialVersion: 1}
	callback, err := flow.Authorize(ctx, request, uid)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(callback)
	oldCode := parsed.Query().Get("code")
	cleanup = append(cleanup, "iam:oidc:code:"+oldCode)
	proof := domain.WithCredentialVersion(ctx, 1)
	session, err := sessions.Create(proof, tid, uid, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cleanup = append(cleanup, "iam:sso:"+tid+":"+session.ID, "iam:sso-user:"+tid+":"+uid)
	oldRefresh := tid + "-old-refresh"
	if err := refresh.Save(proof, oldRefresh, uid, tid, request.ClientID, session.ID, 1, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	cleanup = append(cleanup, refreshTokenKey(oldRefresh))
	token, err := keys.Sign(TokenClaims{Subject: uid, TenantID: tid, Audience: UserinfoAudience, ClientID: request.ClientID, Scope: request.Scope, CredentialVersion: 1}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	legacyToken, err := crypto.Sign(TokenClaims{Subject: uid, TenantID: tid, Audience: UserinfoAudience, ClientID: request.ClientID, Scope: request.Scope}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.VerifyToken(ctx, legacyToken); err == nil {
		t.Fatal("legacy JWT silently adopted current generation")
	}
	legacySession := tid + "-legacy"
	legacyKey := "iam:sso:" + tid + ":" + legacySession
	if err := rdb.Set(ctx, legacyKey, uid, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	cleanup = append(cleanup, legacyKey)
	if _, err := sessions.Get(ctx, tid, legacySession); !errors.Is(err, sso.ErrNoSession) {
		t.Fatal("legacy SSO accepted")
	}
	legacyRequest := request
	legacyRequest.CredentialVersion = 0
	legacyCode := tid + "-legacy-code"
	if err := codes.Save(ctx, legacyCode, legacyRequest, uid, time.Minute); err != nil {
		t.Fatal(err)
	}
	cleanup = append(cleanup, "iam:oidc:code:"+legacyCode)
	if _, err := flow.Exchange(ctx, legacyCode, verifier, request.ClientID, request.RedirectURI); err == nil {
		t.Fatal("legacy code upgraded")
	}
	legacyRefresh := tid + "-legacy-refresh"
	if err := NewRefreshStore(one, nil, revocations).Save(ctx, legacyRefresh, uid, tid, request.ClientID, "", 1, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	cleanup = append(cleanup, refreshTokenKey(legacyRefresh))
	if _, err := flow.Refresh(ctx, legacyRefresh); err == nil {
		t.Fatal("legacy refresh upgraded")
	}
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Updates(map[string]any{"password_hash": "new-password-hash", "credential_version": gorm.Expr("credential_version + 1")}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := keys.VerifyToken(ctx, token); !errors.Is(err, ErrTokenRevoked) {
		t.Fatal("old JWT revived")
	}
	if _, err := sessions.Get(ctx, tid, session.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatal("old SSO adopted new generation")
	}
	if _, err := flow.Exchange(ctx, oldCode, verifier, request.ClientID, request.RedirectURI); err == nil {
		t.Fatal("old authorization code adopted new generation")
	}
	if _, err := flow.Refresh(ctx, oldRefresh); err == nil {
		t.Fatal("old refresh adopted new generation")
	}
	request.CredentialVersion = 2
	callback, err = flow.Authorize(ctx, request, uid)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ = url.Parse(callback)
	newCode := parsed.Query().Get("code")
	cleanup = append(cleanup, "iam:oidc:code:"+newCode)
	tokens, err := flow.Exchange(ctx, newCode, verifier, request.ClientID, request.RedirectURI)
	if err != nil {
		t.Fatal(err)
	}
	cleanup = append(cleanup, refreshTokenKey(tokens.RefreshToken))
	claims, err := keys.VerifyToken(ctx, tokens.AccessToken)
	if err != nil || claims.CredentialVersion != 2 {
		t.Fatal("new authentication failed to preserve original generation")
	}
	refreshed, err := flow.Refresh(ctx, tokens.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	cleanup = append(cleanup, refreshTokenKey(refreshed.RefreshToken))
	claims, err = keys.VerifyToken(ctx, refreshed.AccessToken)
	if err != nil || claims.CredentialVersion != 2 {
		t.Fatal("refresh changed generation")
	}
	if err := gdb.Callback().Query().Before("gorm:query").Register("b1:state-unavailable", func(tx *gorm.DB) {
		if tx.Statement.Table == "users" {
			tx.AddError(errors.New("injected state failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	_, err = keys.VerifyToken(ctx, refreshed.AccessToken)
	_ = gdb.Callback().Query().Remove("b1:state-unavailable")
	if !errors.Is(err, ErrRevocationUnavailable) {
		var api *response.APIError
		if !errors.As(err, &api) || api.Code != response.CodeStateUnavailable {
			t.Fatal("authority failure became an authentication rejection")
		}
	}
}

type b1Clients struct{ client *Client }

func (c b1Clients) GetByClientID(_ context.Context, tenant, client string) (*Client, error) {
	if c.client.TenantID != tenant || c.client.ClientID != client {
		return nil, ErrClientNotFound
	}
	return c.client, nil
}
