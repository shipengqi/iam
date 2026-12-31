package handler_test

import (
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"

	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
)

// TestMountIdempotentAcrossInstances 守护 Mount 的两个相反性质：同一实例重复挂载
// 必须是空操作（否则 gin 因重复注册 panic），不同实例仍必须完成注册。
func TestMountIdempotentAcrossInstances(t *testing.T) {
	first := httpsurface.New(httpsurface.Deps{})
	second := httpsurface.New(httpsurface.Deps{})
	router, _, _ := newOIDCRouter()

	router.Mount(nil)
	router.Mount(first)
	router.Mount(first) // 同实例重复：不得 panic
	router.Mount(second)

	for _, s := range []*httpsurface.Surface{first, second} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("mounted surface status = %d, want 200", w.Code)
		}
	}
}

// sharedPolicyUsers 提供带凭据代际的用户；会话签发要求 CredentialVersion > 0。
type sharedPolicyUsers struct{}

func (sharedPolicyUsers) GetByID(ctx context.Context, tenantID, userID string) (*domain.User, error) {
	if tenantID != "t1" || userID != "u1" {
		return nil, webauthn.ErrNotFound
	}
	return &domain.User{ID: "u1", TenantID: "t1", Username: "alice", DisplayName: "Alice",
		Status: "active", CredentialVersion: 1}, nil
}

func (sharedPolicyUsers) FindByIdentifier(ctx context.Context, tenantID, identifier string) (*domain.User, error) {
	if tenantID == "t1" && identifier == "alice" {
		return sharedPolicyUsers{}.GetByID(ctx, tenantID, "u1")
	}
	return nil, webauthn.ErrNotFound
}

func (sharedPolicyUsers) SetMFAEnabled(ctx context.Context, tenantID, userID string, enabled bool) error {
	return nil
}

// sharedPolicyAuthenticator 生成最小 ES256 认证器响应，供 Passkey 成功路径使用。
// 测试必须走完整的 login/finish，才能真正触发端点读取共享 Cookie 策略。
type sharedPolicyAuthenticator struct {
	key        *ecdsa.PrivateKey
	credential []byte
	counter    uint32
}

func newSharedPolicyAuthenticator(t *testing.T) *sharedPolicyAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	return &sharedPolicyAuthenticator{key: key, credential: credID}
}

func (v *sharedPolicyAuthenticator) coseKey() []byte {
	cose := map[int]any{
		1:  2, // kty: EC2
		3:  -7,
		-1: 1,
		-2: v.key.PublicKey.X.FillBytes(make([]byte, 32)),
		-3: v.key.PublicKey.Y.FillBytes(make([]byte, 32)),
	}
	buf, _ := cbor.Marshal(cose)
	return buf
}

func (v *sharedPolicyAuthenticator) authData(flags byte, includeCredential bool) []byte {
	rpHash := sha256.Sum256([]byte("localhost"))
	data := append([]byte{}, rpHash[:]...)
	data = append(data, flags)
	counter := make([]byte, 4)
	binary.BigEndian.PutUint32(counter, v.counter)
	data = append(data, counter...)
	if includeCredential {
		data = append(data, make([]byte, 16)...)
		length := make([]byte, 2)
		binary.BigEndian.PutUint16(length, uint16(len(v.credential)))
		data = append(data, length...)
		data = append(data, v.credential...)
		data = append(data, v.coseKey()...)
	}
	return data
}

func (v *sharedPolicyAuthenticator) registrationResponse(challenge string) json.RawMessage {
	cd, _ := json.Marshal(map[string]any{
		"type": "webauthn.create", "challenge": challenge,
		"origin": "http://localhost:5173", "crossOrigin": false,
	})
	authData := v.authData(0x41|0x04, true)
	att, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	b64 := base64.RawURLEncoding.EncodeToString
	response, _ := json.Marshal(map[string]any{
		"id": b64(v.credential), "rawId": b64(v.credential), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64(cd), "attestationObject": b64(att),
		},
		"clientExtensionResults": map[string]any{},
	})
	return response
}

func (v *sharedPolicyAuthenticator) assertionResponse(challenge, userID string) json.RawMessage {
	cd, _ := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": challenge,
		"origin": "http://localhost:5173", "crossOrigin": false,
	})
	authData := v.authData(0x01|0x04, false)
	clientHash := sha256.Sum256(cd)
	signed := append(append([]byte{}, authData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, v.key, digest[:])
	if err != nil {
		panic(err)
	}
	signature, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		panic(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	response, _ := json.Marshal(map[string]any{
		"id": b64(v.credential), "rawId": b64(v.credential), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64(cd), "authenticatorData": b64(authData),
			"signature": b64(signature), "userHandle": b64([]byte(userID)),
		},
		"clientExtensionResults": map[string]any{},
	})
	return response
}

// TestSingleCookiePolicyAcrossAllEndpoints 证明共享 Surface 上的请求级策略
// 被登录、OIDC、WebAuthn 与 federation 端点一致读取：注入的 fake 记录每个
// 端点的读取，并统一返回 Secure=true，端点下发的 Set-Cookie 因此全部带 Secure。
func TestSingleCookiePolicyAcrossAllEndpoints(t *testing.T) {
	surface := httpsurface.New(httpsurface.Deps{Admission: tenantadmission.NewStubAdmission()})
	var mu sync.Mutex
	reads := map[string]int{}
	surface.SetSecureCookiePolicy(func(req *http.Request) bool {
		mu.Lock()
		reads[req.URL.Path]++
		mu.Unlock()
		return true
	})

	ctx := context.Background()
	sessions := sso.NewMemoryStore()
	issuer := sessionissue.NewStub(sessions)

	// 登录模块：会话签发 seam 在构造期注入，登录端点走真实交付路径。
	store := newMemStore()
	addUser(store, "13800000001", "Str0ng!Pass")
	login := newTestRouter(store, testsupport.AuthRouterOptions{SessionIss: issuer})
	login.Mount(surface)

	// OIDC 模块：复用现有登出装配，产生一条可撤销的当前会话。
	oidcRouter, _, _, _, _ := e2Router(t, func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = issuer
	})
	oidcRouter.Mount(surface)
	sess, err := sessions.Create(ctx, "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// WebAuthn 模块：先在 manager 上完成注册，再走 HTTP login/begin + finish。
	manager, err := webauthn.NewManager(
		webauthn.Config{RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"}},
		sharedPolicyUsers{}, &webauthn.MemoryCredentialStore{}, webauthn.NewMemorySessionStore(),
	)
	if err != nil {
		t.Fatal(err)
	}
	va := newSharedPolicyAuthenticator(t)
	options, regSessionID, err := manager.BeginRegistration(ctx, "t1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	creation := options.(protocol.PublicKeyCredentialCreationOptions)
	if _, err := manager.FinishRegistration(ctx, "t1", "u1", regSessionID,
		va.registrationResponse(creation.Challenge.String())); err != nil {
		t.Fatal(err)
	}
	waAuthUsers := newMemStore()
	waAuthUsers.add(&domain.User{ID: "u1", TenantID: "t1", Username: "alice", Status: "active", CredentialVersion: 1})
	completion := testsupport.AuthUsecase(waAuthUsers, waAuthUsers, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		tenantadmission.NewStubAdmission()).Completion()
	waRouter := handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
		Surface: surface, Manager: manager, Sessions: sessions, SessionIss: issuer,
		SelfService: testsupport.StubSelfService(sessions, issuer, completion, manager),
		Keys:        oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, "")),
		Completion:  completion,
		Issuer:      "https://auth.example.com",
		Limiter:     ratelimit.NewNoop(),
	})
	waRouter.Mount(surface)

	// federation 模块：LDAP 登录端点在调用 service 之前就读取请求级 secure 判定。
	fedSvc := federation.NewService(
		&fakeFederationProviders{providers: map[string]*domain.IdentityProvider{}},
		federation.NewMemoryStateStore(), fakeFederationResolver{},
		sessionissue.NewStub(sso.NewMemoryStore()), "http://localhost", nil, completiontest.ForUser(&domain.User{ID: "u_federated", Status: "active", CredentialVersion: 1}, tenantadmission.NewStubAdmission()),
	)
	fedRouter := handler.NewFederationRouter(handler.FederationRouterDeps{
		Surface: surface, Service: fedSvc,
		Subjects: handler.NewSubjectResolver(sso.NewMemoryStore(),
			oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))),
		Limiter: ratelimit.NewNoop(),
	})
	fedRouter.Mount(surface)

	beginW := doJSON(t, surface, http.MethodPost, "/api/v1/webauthn/login/begin", `{"identifier":"alice"}`, "t1")
	if beginW.Code != http.StatusOK {
		t.Fatalf("webauthn begin status=%d body=%s", beginW.Code, beginW.Body.String())
	}
	waData := decodeEnvelope(t, beginW.Body.Bytes())
	var waSessionID string
	if err := json.Unmarshal(waData["session_id"], &waSessionID); err != nil || waSessionID == "" {
		t.Fatalf("webauthn begin session id missing: %s err=%v", beginW.Body.String(), err)
	}
	var assertionOptions struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(waData["options"], &assertionOptions); err != nil {
		t.Fatal(err)
	}
	waBody, err := json.Marshal(map[string]any{
		"session_id": waSessionID,
		"credential": json.RawMessage(va.assertionResponse(assertionOptions.Challenge, "u1")),
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name             string
		method, path     string
		body             string
		tenant           string
		cookie           *http.Cookie
		wantPath         string
		wantSecureCookie bool
	}{
		{
			name: "login", method: http.MethodPost, path: "/api/v1/auth/login",
			body: `{"identifier":"13800000001","password":"Str0ng!Pass"}`, tenant: "t_1",
			wantPath: "/api/v1/auth/login", wantSecureCookie: true,
		},
		{
			name: "oidc end_session", method: http.MethodGet, path: "/oauth2/end_session?client_id=app1",
			tenant: "t_1", cookie: &http.Cookie{Name: sessionissue.CookieName, Value: sess.ID},
			wantPath: "/oauth2/end_session", wantSecureCookie: true,
		},
		{
			name: "webauthn login finish", method: http.MethodPost, path: "/api/v1/webauthn/login/finish",
			body: string(waBody), tenant: "t1",
			wantPath: "/api/v1/webauthn/login/finish", wantSecureCookie: true,
		},
		{
			name: "federation password login", method: http.MethodPost, path: "/api/v1/federation/ldap/login",
			tenant: "t_test", wantPath: "/api/v1/federation/ldap/login",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			for k := range reads {
				delete(reads, k)
			}
			mu.Unlock()

			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			if tc.tenant != "" {
				req.Header.Set("X-Tenant-ID", tc.tenant)
			}
			if tc.cookie != nil {
				req.AddCookie(tc.cookie)
			}
			w := httptest.NewRecorder()
			surface.ServeHTTP(w, req)

			mu.Lock()
			read := reads[tc.wantPath]
			mu.Unlock()
			if read == 0 {
				t.Fatalf("端点未读取共享 Cookie 策略: %s; status=%d body=%s",
					tc.wantPath, w.Code, w.Body.String())
			}
			if !tc.wantSecureCookie {
				return
			}
			found := false
			for _, c := range w.Result().Cookies() {
				if c.Name == sessionissue.CookieName {
					found = true
					if !c.Secure {
						t.Fatalf("会话 Cookie 未继承共享策略: %+v; body=%s", c, w.Body.String())
					}
				}
			}
			if !found {
				t.Fatalf("端点未写入会话 Cookie: status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}
