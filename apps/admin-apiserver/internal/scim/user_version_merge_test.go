package scim_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
)

// TestAdminWriteAdvancesSCIMETag 守住本次合并的核心价值：
// 管理端改用户（不经过 SCIM）也必须推进 SCIM 的 ETag，旧 If-Match 必须失效。
// 合并前 ext.version 独立，管理端写入不会推进它，SCIM 客户端能用陈旧视图覆盖。
func TestAdminWriteAdvancesSCIMETag(t *testing.T) {
	userRepo := repository.NewMemoryUserRepository()
	orgRepo := repository.NewMemoryOrgRepository()
	userSvc := newUserSvcForTest(userRepo, orgRepo)
	plain := "scim-test-token"
	sum := sha256.Sum256([]byte(plain))
	tokens := &fakeTokenRepo{token: domain.SCIMToken{
		ID: "t1", TenantID: "t_test", Name: "test",
		TokenHash: hex.EncodeToString(sum[:]), CreatedAt: time.Now().UTC(),
	}}
	router := scim.NewRouter(
		userSvc.SCIMProvisioner(repository.NewMemorySCIMGroupRepository(), repository.NewMemorySCIMUserExtRepository()),
		tokens,
	)

	user := createSCIMUser(t, router, plain, "version-user", "ext-version-user")
	w := request(router, http.MethodGet, "/scim/v2/Users/"+user.ID, plain, "")
	etagBefore := w.Header().Get("ETag")
	if etagBefore == "" {
		t.Fatal("missing ETag before admin write")
	}

	// 模拟管理端（非 SCIM）修改用户资料。
	name := "Changed By Admin"
	ctx := domain.WithTenant(context.Background(), "t_test")
	if _, err := userSvc.Update(ctx, user.ID, service.UserUpdateInput{DisplayName: &name}); err != nil {
		t.Fatalf("admin update: %v", err)
	}

	w = request(router, http.MethodGet, "/scim/v2/Users/"+user.ID, plain, "")
	etagAfter := w.Header().Get("ETag")
	if etagAfter == etagBefore || etagAfter == "" {
		t.Fatalf("admin write must advance SCIM ETag: before=%s after=%s", etagBefore, etagAfter)
	}

	// 旧 ETag 不得再通过 If-Match 覆盖管理端刚写入的资料。
	body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"version-user","displayName":"Stale Admin Overwrite","active":true}`
	w = httptestServe(router, httptestRequestWithHeader(http.MethodPut, "/scim/v2/Users/"+user.ID, plain, body, "If-Match", etagBefore))
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale If-Match must fail: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(router, http.MethodGet, "/scim/v2/Users/"+user.ID, plain, "")
	if !strings.Contains(w.Body.String(), "Changed By Admin") {
		t.Fatalf("stale SCIM write overwrote admin data: %s", w.Body.String())
	}
}
