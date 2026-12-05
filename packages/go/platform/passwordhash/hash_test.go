package passwordhash

import (
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHashVerifyAcrossLengths(t *testing.T) {
	h := Default()
	cases := []string{
		"a",
		"correct-horse-battery-staple",
		strings.Repeat("a", 72),
		strings.Repeat("a", 128),
		strings.Repeat("汉", 40),
		strings.Repeat("🔒a", 100),
	}
	for _, password := range cases {
		encoded, err := h.Hash(password)
		if err != nil {
			t.Fatalf("Hash(len=%d bytes=%d): %v", len([]rune(password)), len(password), err)
		}
		if !strings.HasPrefix(encoded, Prefix) {
			t.Fatalf("Hash missing version prefix")
		}
		if !h.Verify(encoded, password) {
			t.Fatalf("Verify failed for len=%d bytes=%d", len([]rune(password)), len(password))
		}
		if h.Verify(encoded, password+"x") {
			t.Fatalf("Verify accepted wrong password for len=%d", len([]rune(password)))
		}
	}
}

func TestLegacyHashVerifyAndRehash(t *testing.T) {
	h := Default()
	legacy, err := bcrypt.GenerateFromPassword([]byte("ChangeMe123!"), DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	old := string(legacy)
	if !h.Verify(old, "ChangeMe123!") {
		t.Fatal("legacy hash should still verify")
	}
	if h.IsCurrent(old) {
		t.Fatal("legacy hash must be marked for rehash")
	}
	current, err := h.Hash("ChangeMe123!")
	if err != nil {
		t.Fatal(err)
	}
	if !h.IsCurrent(current) {
		t.Fatal("fresh hash must be current")
	}
}

func TestCostAndInvalidHash(t *testing.T) {
	h := Default()
	encoded, err := h.Hash("secret")
	if err != nil {
		t.Fatal(err)
	}
	cost, err := h.Cost(encoded)
	if err != nil || cost != DefaultCost {
		t.Fatalf("Cost() = %d, %v; want %d", cost, err, DefaultCost)
	}
	if h.Verify("not-a-bcrypt-hash", "secret") {
		t.Fatal("Verify accepted malformed hash")
	}
	if h.Verify(encoded, "") {
		t.Fatal("Verify accepted empty password")
	}
}

func TestNewRejectsInvalidCost(t *testing.T) {
	if _, err := New(0); err == nil {
		t.Fatal("New accepted cost 0")
	}
	if _, err := New(32); err == nil {
		t.Fatal("New accepted cost 32")
	}
}
