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
	if err := m.FinishRegistration(ctx, "t1", "u1", sessionID, va.registrationResponse(creation.Challenge.String())); err != nil {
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
	if err := m.FinishRegistration(ctx, "t1", "u1", sessionID, va.registrationResponse("wrong-challenge")); err == nil {
		t.Fatal("registration with wrong challenge must fail")
	}
}

func TestWebAuthnDisabledUserCannotAuthenticate(t *testing.T) {
	m, _, _, users := newTestManager(t)
	users.users["u1"].Status = "disabled"
	if _, _, err := m.BeginLogin(context.Background(), "t1", "alice"); err != ErrUserDisabled {
		t.Fatalf("expected ErrUserDisabled, got %v", err)
	}
}
