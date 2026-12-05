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

func argon2TestHasher(t *testing.T) *Hasher {
	t.Helper()
	h, err := NewWithConfig(Config{
		Algorithm: AlgorithmArgon2id,
		Argon2: Argon2Params{
			MemoryKiB: 8 * 1024, Time: 1, Threads: 1, KeyLength: 32, SaltLength: 16,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestArgon2idHashVerifyAndCurrent(t *testing.T) {
	h := argon2TestHasher(t)
	if h.Algorithm() != AlgorithmArgon2id {
		t.Fatalf("algorithm = %q", h.Algorithm())
	}
	for _, password := range []string{"short", strings.Repeat("汉", 40), strings.Repeat("x", 200)} {
		encoded, err := h.Hash(password)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(encoded, Argon2Prefix) {
			t.Fatalf("argon2id hash missing version prefix: %q", encoded[:16])
		}
		if !h.Verify(encoded, password) {
			t.Fatalf("argon2id verify failed for %q, hash=%q", password, encoded)
		}
		if h.Verify(encoded, password+"x") {
			t.Fatal("argon2id verify accepted wrong password")
		}
		if !h.IsCurrent(encoded) {
			t.Fatal("fresh argon2id hash must be current")
		}
	}
	first, _ := h.Hash("same-password")
	second, _ := h.Hash("same-password")
	if first == second {
		t.Fatal("argon2id salts must be random")
	}
}

func TestAlgorithmsCrossVerifyButMarkForUpgrade(t *testing.T) {
	argon := argon2TestHasher(t)
	bcryptHasher := Default()

	argonHash, err := argon.Hash("Cross-Algorithm-Passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if !bcryptHasher.Verify(argonHash, "Cross-Algorithm-Passphrase") {
		t.Fatal("bcrypt-configured hasher must still verify argon2id hashes")
	}
	if bcryptHasher.IsCurrent(argonHash) {
		t.Fatal("argon2id hash must be marked for upgrade under bcrypt config")
	}

	bcryptHash, err := bcryptHasher.Hash("Cross-Algorithm-Passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if !argon.Verify(bcryptHash, "Cross-Algorithm-Passphrase") {
		t.Fatal("argon2id-configured hasher must still verify bcrypt hashes")
	}
	if argon.IsCurrent(bcryptHash) {
		t.Fatal("bcrypt hash must be marked for upgrade under argon2id config")
	}
}

func TestArgon2idRejectsTamperedAndUnsafeHashes(t *testing.T) {
	h := argon2TestHasher(t)
	encoded, err := h.Hash("secret")
	if err != nil {
		t.Fatal(err)
	}
	if h.Verify(encoded[:len(encoded)-2]+"AA", "secret") {
		t.Fatal("tampered argon2id hash verified")
	}
	if !strings.Contains(encoded, "m=8192,t=1,p=1,l=32") {
		t.Fatalf("argon2id hash must carry parameters: %q", encoded)
	}
	cases := []string{
		"$iam-argon2id$malformed",
		"$iam-argon2id$m=1,t=1,p=1,l=32$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}
	for _, hash := range cases {
		if h.Verify(hash, "secret") {
			t.Errorf("unsafe hash accepted: %q", hash)
		}
	}
}

func TestFromEnvValidatesAlgorithmAndParameters(t *testing.T) {
	t.Setenv(EnvAlgorithm, "argon2id")
	t.Setenv(EnvBcryptCost, "11")
	t.Setenv(EnvArgon2MemoryKiB, "16384")
	t.Setenv(EnvArgon2Time, "2")
	t.Setenv(EnvArgon2Threads, "2")
	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Algorithm != AlgorithmArgon2id || cfg.BcryptCost != 11 ||
		cfg.Argon2.MemoryKiB != 16384 || cfg.Argon2.Time != 2 || cfg.Argon2.Threads != 2 {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	t.Setenv(EnvBcryptCost, "not-a-number")
	if _, err := FromEnv(); err == nil {
		t.Fatal("invalid bcrypt cost must fail at startup")
	}
}

func TestNewWithConfigRejectsUnsupportedAlgorithm(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Algorithm = "scrypt"
	if _, err := NewWithConfig(cfg); err == nil {
		t.Fatal("unsupported algorithm accepted")
	}
}
