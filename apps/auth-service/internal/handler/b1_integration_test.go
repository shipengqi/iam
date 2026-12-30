package handler_test

import (
	"encoding/json"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestB1MFAConfirmationWithPersistentSession(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	database := db.New(gdb)
	addr := os.Getenv("B1_REDIS_ADDR")
	if addr == "" {
		t.Fatal("B1 Redis required")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	sessions := sso.NewVersionedStore(sso.NewRedisStore(rdb), credentialstate.New(database))
	session, err := sessions.Create(authn.WithContext(domain.WithCredentialVersion(ctx, 1),
		authn.NewContext(tid, uid, 1, time.Now().UTC(), authn.MethodPassword)), tid, uid, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer sessions.DeleteUserSessions(ctx, tid, uid)
	store, err := mfa.NewGormSecretStore(database, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	// C2 起，确认首码会递增代际并用新证据重签会话，因此这两项依赖必须装配。
	// 老装配只返回 {confirmed:true}，会话仍停在旧代际，随后 authorize 被静默拒绝。
	adm := tenantadmission.NewStubAdmission()
	users := usecase.NewGormUserStore(database)
	uc := testsupport.AuthUsecase(users, users, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		MFA:        mfa.NewManager("IAM", store),
		Subject:    handler.NewSubjectResolver(sessions, nil),
		Challenges: mfachallenge.NewMemoryStore(),
		SessionIss: issuer,
	})
	result := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/enroll", "{}", tid, session.ID)
	if result.Code != http.StatusOK {
		t.Fatalf("enroll status=%d", result.Code)
	}
	var body struct {
		Data mfa.Enrollment `json:"data"`
	}
	if err := json.Unmarshal(result.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	oldSecret := body.Data.Secret
	code, _ := totp.GenerateCode(oldSecret, time.Now())
	payload, _ := json.Marshal(map[string]string{"code": code})
	result = doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/confirm", string(payload), tid, session.ID)
	if result.Code != http.StatusOK {
		t.Fatalf("confirm status=%d body=%s", result.Code, result.Body.String())
	}
	if _, err := sessions.Get(ctx, tid, session.ID); err == nil {
		t.Fatal("old session survived credential generation change")
	}
	var user domain.User
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if user.CredentialVersion != 2 || !user.MFARequired || !user.MFAEnabled {
		t.Fatal("confirmation did not commit factor and generation together")
	}

	// AUTH-07：已登录用户重绑 TOTP 时，enroll 不能提前递增代际，
	// 否则同一会话在随后的 confirm 会被判为旧证据，重绑永久卡死。
	upgraded := iamSSOCookie(t, result)
	result = doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/enroll", "{}", tid, upgraded.Value)
	if result.Code != http.StatusOK {
		t.Fatalf("re-enroll status=%d body=%s", result.Code, result.Body.String())
	}
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if user.CredentialVersion != 2 {
		t.Fatalf("re-enroll changed credential_version to %d before confirmation", user.CredentialVersion)
	}
	body = struct {
		Data mfa.Enrollment `json:"data"`
	}{}
	if err := json.Unmarshal(result.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	// 已有 active TOTP：重绑确认必须提供当前 active 认证器的动态码。
	at := time.Now().Add(30 * time.Second)
	newCode, _ := totp.GenerateCode(body.Data.Secret, at)
	oldCode, _ := totp.GenerateCode(oldSecret, at)
	payload, _ = json.Marshal(map[string]string{"code": newCode, "current_code": oldCode})
	result = doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/confirm", string(payload), tid, upgraded.Value)
	if result.Code != http.StatusOK {
		t.Fatalf("re-enroll confirmation with the same session status=%d body=%s", result.Code, result.Body.String())
	}
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if user.CredentialVersion != 3 {
		t.Fatalf("re-enroll confirmation credential_version = %d, want 3", user.CredentialVersion)
	}
}
