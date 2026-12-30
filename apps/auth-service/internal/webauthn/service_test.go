package webauthn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	lib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
)

type fakeUsers struct {
	users map[string]*domain.User
	mfa   map[string]bool
}

func newFakeUsers() *fakeUsers {
	return &fakeUsers{
		users: map[string]*domain.User{
			"u1": {ID: "u1", TenantID: "t1", Username: "alice", DisplayName: "Alice", Status: "active"},
		},
		mfa: map[string]bool{},
	}
}

func (f *fakeUsers) GetByID(ctx context.Context, tenantID, id string) (*domain.User, error) {
	u, ok := f.users[id]
	if !ok || tenantID != "t1" {
		return nil, ErrNotFound
	}
	return u, nil
}

func (f *fakeUsers) FindByIdentifier(ctx context.Context, tenantID, identifier string) (*domain.User, error) {
	for _, u := range f.users {
		if tenantID == "t1" && identifier == u.Username {
			return u, nil
		}
	}
	return nil, ErrNotFound
}

func (f *fakeUsers) SetMFAEnabled(ctx context.Context, tenantID, id string, enabled bool) error {
	f.mfa[id] = enabled
	return nil
}

func webauthnSessionData() lib.SessionData {
	return lib.SessionData{Challenge: "challenge", UserID: []byte("u1"), Expires: time.Now().Add(time.Minute)}
}

func newTestManager(t *testing.T) (*Manager, *MemoryCredentialStore, *MemorySessionStore, *fakeUsers) {
	t.Helper()
	users := newFakeUsers()
	creds := &MemoryCredentialStore{}
	sessions := NewMemorySessionStore()
	m, err := NewManager(Config{
		RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"},
	}, users, creds, sessions)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m, creds, sessions, users
}

// virtualAuthenticator 生成符合 WebAuthn 规范的最小 ES256 认证器响应（fmt=none）。
type virtualAuthenticator struct {
	key        *ecdsa.PrivateKey
	credential []byte
	counter    uint32
}

func newVirtualAuthenticator(t *testing.T) *virtualAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	return &virtualAuthenticator{key: key, credential: credID}
}

func (v *virtualAuthenticator) coseKey() []byte {
	cose := map[int]any{
		1:  2,  // kty: EC2
		3:  -7, // alg: ES256
		-1: 1,  // crv: P-256
		-2: v.key.PublicKey.X.FillBytes(make([]byte, 32)),
		-3: v.key.PublicKey.Y.FillBytes(make([]byte, 32)),
	}
	buf, _ := cbor.Marshal(cose)
	return buf
}

func (v *virtualAuthenticator) authData(flags byte, includeCredential bool) []byte {
	rpHash := sha256.Sum256([]byte("localhost"))
	data := append([]byte{}, rpHash[:]...)
	data = append(data, flags)
	counter := make([]byte, 4)
	binary.BigEndian.PutUint32(counter, v.counter)
	data = append(data, counter...)
	if includeCredential {
		data = append(data, make([]byte, 16)...) // AAGUID
		length := make([]byte, 2)
		binary.BigEndian.PutUint16(length, uint16(len(v.credential)))
		data = append(data, length...)
		data = append(data, v.credential...)
		data = append(data, v.coseKey()...)
	}
	return data
}

func clientData(ceremony, challenge string) []byte {
	data, _ := json.Marshal(map[string]any{
		"type":        ceremony,
		"challenge":   challenge,
		"origin":      "http://localhost:5173",
		"crossOrigin": false,
	})
	return data
}

func (v *virtualAuthenticator) registrationResponse(challenge string) json.RawMessage {
	cd := clientData("webauthn.create", challenge)
	authData := v.authData(0x41|0x04, true) // UP | UV | AT
	att, _ := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	})
	b64 := base64.RawURLEncoding.EncodeToString
	response, _ := json.Marshal(map[string]any{
		"id":    b64(v.credential),
		"rawId": b64(v.credential),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(cd),
			"attestationObject": b64(att),
		},
		"clientExtensionResults": map[string]any{},
	})
	return response
}

func (v *virtualAuthenticator) assertionResponse(challenge, userID string) json.RawMessage {
	cd := clientData("webauthn.get", challenge)
	authData := v.authData(0x01|0x04, false) // UP | UV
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
		"id":    b64(v.credential),
		"rawId": b64(v.credential),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(cd),
			"authenticatorData": b64(authData),
			"signature":         b64(signature),
			"userHandle":        b64([]byte(userID)),
		},
		"clientExtensionResults": map[string]any{},
	})
	return response
}

func TestWebAuthnRegistrationAndLoginRoundTrip(t *testing.T) {
	m, creds, _, users := newTestManager(t)
	ctx := context.Background()
	va := newVirtualAuthenticator(t)

	options, sessionID, err := m.BeginRegistration(ctx, "t1", "u1")
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	creation, ok := options.(protocol.PublicKeyCredentialCreationOptions)
	if !ok {
		t.Fatalf("unexpected options type %T", options)
	}
	if _, err := m.FinishRegistration(ctx, "t1", "u1", sessionID, va.registrationResponse(creation.Challenge.String())); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	if users.mfa["u1"] {
		t.Fatal("registration must not change MFA requirements through a flag")
	}
	stored, err := creds.List(ctx, "t1", "u1")
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored credentials=%d err=%v", len(stored), err)
	}

	options, sessionID, err = m.BeginLogin(ctx, "t1", "alice")
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	assertion, ok := options.(protocol.PublicKeyCredentialRequestOptions)
	if !ok {
		t.Fatalf("unexpected options type %T", options)
	}
	user, err := m.FinishLogin(ctx, "t1", sessionID, va.assertionResponse(assertion.Challenge.String(), "u1"))
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if user.ID != "u1" {
		t.Fatalf("unexpected user %+v", user)
	}
}

func TestWebAuthnSessionSingleUseAndTenantIsolation(t *testing.T) {
	m, _, sessions, _ := newTestManager(t)
	ctx := context.Background()
	data := webauthnSessionData()
	if err := sessions.Save(ctx, "t1", CeremonyLogin, "s1", data, DefaultSessionTTL); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Take(ctx, "t2", CeremonyLogin, "s1"); err == nil {
		t.Fatal("cross-tenant session must be rejected")
	}
	if _, err := sessions.Take(ctx, "t1", CeremonyRegistration, "s1"); err == nil {
		t.Fatal("session from another ceremony must be rejected")
	}
	if _, err := sessions.Take(ctx, "t1", CeremonyLogin, "s1"); err != nil {
		t.Fatalf("first Take should succeed: %v", err)
	}
	if _, err := sessions.Take(ctx, "t1", CeremonyLogin, "s1"); err != ErrSessionInvalid {
		t.Fatalf("second Take should fail: %v", err)
	}

	// Finish 阶段用错 challenge 必须失败。
	options, sessionID, err := m.BeginRegistration(ctx, "t1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := options.(protocol.PublicKeyCredentialCreationOptions); !ok {
		t.Fatalf("unexpected options type %T", options)
	}
	va := newVirtualAuthenticator(t)
	if _, err := m.FinishRegistration(ctx, "t1", "u1", sessionID, va.registrationResponse("wrong-challenge")); err == nil {
		t.Fatal("registration with wrong challenge must fail")
	}
}

// 注册仪式绑定到发起者的主体：另一个用户即使拿到 session_id 也不能完成该仪式。
func TestWebAuthnRegistrationRejectsCrossAccountCeremony(t *testing.T) {
	m, creds, _, users := newTestManager(t)
	users.users["u2"] = &domain.User{ID: "u2", TenantID: "t1", Username: "bob", DisplayName: "Bob", Status: "active"}
	ctx := context.Background()
	va := newVirtualAuthenticator(t)

	options, sessionID, err := m.BeginRegistration(ctx, "t1", "u1")
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	creation := options.(protocol.PublicKeyCredentialCreationOptions)
	if _, err := m.FinishRegistration(ctx, "t1", "u2", sessionID,
		va.registrationResponse(creation.Challenge.String())); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("cross-account finish error = %v, want ErrSessionInvalid", err)
	}
	if stored, err := creds.List(ctx, "t1", "u2"); err != nil || len(stored) != 0 {
		t.Fatalf("cross-account ceremony wrote credential: %d %v", len(stored), err)
	}
}

func TestWebAuthnDisabledUserCannotAuthenticate(t *testing.T) {
	m, _, _, users := newTestManager(t)
	users.users["u1"].Status = "disabled"
	if _, _, err := m.BeginLogin(context.Background(), "t1", "alice"); err != ErrUserDisabled {
		t.Fatalf("expected ErrUserDisabled, got %v", err)
	}
}

// bumpingCreds 让内存存储也遵守生产存储的不变式：凭据集变更与账号代际递增
// 在同一次提交里完成（GormCredentialStore 在事务内直接 UPDATE users）。
// 内存实现不碰用户表，这里显式补齐，否则「变更后返回新代际」永远看不到真实变化。
type bumpingCreds struct {
	*MemoryCredentialStore
	users *fakeUsers
}

func (c *bumpingCreds) Save(ctx context.Context, tenantID, userID string, cred *lib.Credential) error {
	if err := c.MemoryCredentialStore.Save(ctx, tenantID, userID, cred); err != nil {
		return err
	}
	c.users.users[userID].CredentialVersion++
	return nil
}

func (c *bumpingCreds) Delete(ctx context.Context, tenantID, userID string, credentialID []byte) error {
	if err := c.MemoryCredentialStore.Delete(ctx, tenantID, userID, credentialID); err != nil {
		return err
	}
	c.users.users[userID].CredentialVersion++
	return nil
}

// newBumpingManager 装配一个「凭据变更会递增代际」的 manager。
func newBumpingManager(t *testing.T) (*Manager, *bumpingCreds, *fakeUsers) {
	t.Helper()
	users := newFakeUsers()
	users.users["u1"].CredentialVersion = 1
	creds := &bumpingCreds{MemoryCredentialStore: &MemoryCredentialStore{}, users: users}
	m, err := NewManager(Config{
		RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"},
	}, users, creds, NewMemorySessionStore())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m, creds, users
}

// loginOnce 走完整的 begin/finish 断言，返回认证结果。
func loginOnce(t *testing.T, m *Manager, va *virtualAuthenticator) (*domain.User, error) {
	t.Helper()
	ctx := context.Background()
	options, sessionID, err := m.BeginLogin(ctx, "t1", "alice")
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	assertion, ok := options.(protocol.PublicKeyCredentialRequestOptions)
	if !ok {
		t.Fatalf("unexpected options type %T", options)
	}
	return m.FinishLogin(ctx, "t1", sessionID, va.assertionResponse(assertion.Challenge.String(), "u1"))
}

// TestWebAuthnCredentialChangesReportNewGeneration 守护 AUTH-25 的一半：
// 注册与删除都会递增账号凭据代际，Manager 必须把提交后的权威值交回调用方，
// 否则调用方无法把自己的会话换到新代际。
func TestWebAuthnCredentialChangesReportNewGeneration(t *testing.T) {
	m, creds, _ := newBumpingManager(t)
	ctx := context.Background()
	va := newVirtualAuthenticator(t)

	options, sessionID, err := m.BeginRegistration(ctx, "t1", "u1")
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	creation := options.(protocol.PublicKeyCredentialCreationOptions)
	version, err := m.FinishRegistration(ctx, "t1", "u1", sessionID, va.registrationResponse(creation.Challenge.String()))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	if version != 2 {
		t.Fatalf("registration generation = %d, want 2", version)
	}

	version, err = m.DeleteCredential(ctx, "t1", "u1", va.credential)
	if err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if version != 3 {
		t.Fatalf("deletion generation = %d, want 3", version)
	}
	if stored, err := creds.List(ctx, "t1", "u1"); err != nil || len(stored) != 0 {
		t.Fatalf("credential not removed: %d %v", len(stored), err)
	}
}

// TestWebAuthnLoginRejectsClonedAuthenticator 守护 AUTH-25 的另一半：
// 断言里的签名计数器没有前进时，签名仍然合法，但同一私钥可能已被复制。
// 必须拒绝，并且不写回计数器——否则下一此断言会以「计数器前进」通过。
func TestWebAuthnLoginRejectsClonedAuthenticator(t *testing.T) {
	m, creds, _, _ := newTestManager(t)
	ctx := context.Background()
	va := newVirtualAuthenticator(t)

	options, sessionID, err := m.BeginRegistration(ctx, "t1", "u1")
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	creation := options.(protocol.PublicKeyCredentialCreationOptions)
	if _, err := m.FinishRegistration(ctx, "t1", "u1", sessionID, va.registrationResponse(creation.Challenge.String())); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}

	// 第一次断言把计数器推到 3。
	va.counter = 3
	if _, err := loginOnce(t, m, va); err != nil {
		t.Fatalf("first login: %v", err)
	}
	stored, err := creds.List(ctx, "t1", "u1")
	if err != nil || len(stored) != 1 || stored[0].Authenticator.SignCount != 3 {
		t.Fatalf("counter not persisted: %+v err=%v", stored, err)
	}

	// 第二台设备用同一个私钥、更小的计数器签名：这正是克隆告警的定义。
	va.counter = 2
	if _, err := loginOnce(t, m, va); !errors.Is(err, ErrCloneWarning) {
		t.Fatalf("cloned assertion error = %v, want ErrCloneWarning", err)
	}
	stored, err = creds.List(ctx, "t1", "u1")
	if err != nil || len(stored) != 1 {
		t.Fatalf("credential disappeared: %+v err=%v", stored, err)
	}
	if stored[0].Authenticator.SignCount != 3 {
		t.Fatalf("rejected assertion must not rewrite the counter: %d", stored[0].Authenticator.SignCount)
	}
}
