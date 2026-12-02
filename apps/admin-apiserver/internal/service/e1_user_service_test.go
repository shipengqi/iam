package service_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
)

// P1-04: the database excludes empty identifiers; the service must not turn an
// empty phone/email into a uniqueness conflict with every other account.
func TestE1SingleIdentifierCreation(t *testing.T) {
	svc, repo, _ := newUserService()
	for i, email := range []string{"first@e1.test", "second@e1.test"} {
		created, err := svc.Create(userCtx(), service.UserCreateInput{
			Email: email, Password: "Str0ng!Pass",
		})
		if err != nil {
			t.Fatalf("email-only user %d: %v", i, err)
		}
		if created.Phone != "" {
			t.Fatalf("email-only user must keep phone empty: %+v", created)
		}
	}
	for i := 0; i < 2; i++ {
		phone := []string{"13800000011", "13800000012"}[i]
		created, err := svc.Create(userCtx(), service.UserCreateInput{
			Phone: phone, Password: "Str0ng!Pass",
		})
		if err != nil {
			t.Fatalf("phone-only user %d: %v", i, err)
		}
		if created.Email != "" {
			t.Fatalf("phone-only user must keep email empty: %+v", created)
		}
	}
	all, err := repo.List(userCtx(), 0, 20)
	if err != nil || len(all) != 4 {
		t.Fatalf("want 4 accounts, got %d err=%v", len(all), err)
	}
}

func TestE1DuplicateIdentifierStillRejected(t *testing.T) {
	svc, _, _ := newUserService()
	in := service.UserCreateInput{Email: "dup@e1.test", Password: "Str0ng!Pass"}
	if _, err := svc.Create(userCtx(), in); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(userCtx(), in); err == nil {
		t.Fatal("duplicate email must still fail")
	}
}

func TestE1StatusVocabulary(t *testing.T) {
	svc, _, _ := newUserService()
	u, err := svc.Create(userCtx(), service.UserCreateInput{Email: "status@e1.test", Password: "Str0ng!Pass"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetStatus(userCtx(), u.ID, "disabled"); err == nil {
		t.Fatal("backend must reject the UI-only word disabled")
	}
	if _, err := svc.SetStatus(userCtx(), u.ID, "suspended"); err != nil {
		t.Fatalf("backend must accept suspended: %v", err)
	}
	after, err := svc.Get(userCtx(), u.ID)
	if err != nil || after.Status != "suspended" {
		t.Fatalf("status must persist as suspended: %+v err=%v", after, err)
	}
}
