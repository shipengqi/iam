package passwordhash_test

import (
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"testing"
)

func TestValidHashSupportsStoredAlgorithms(t *testing.T) {
	password := "BootstrapPassword123!"
	bcryptHash, err := passwordhash.Default().Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	cfg := passwordhash.DefaultConfig()
	cfg.Algorithm = passwordhash.AlgorithmArgon2id
	argon, err := passwordhash.NewWithConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	argonHash, err := argon.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	for _, hash := range []string{bcryptHash, argonHash, "$2a$12$DssJ/rz2sINc41T1c2P7UOfDr4UdHUYkT.V/LBJRZd1ONxXS6Njcu"} {
		if !passwordhash.IsValid(hash) {
			t.Fatal("supported stored hash rejected")
		}
	}
	for _, hash := range []string{"", password, "$2a$12$", passwordhash.Prefix, bcryptHash[:len(bcryptHash)-1], bcryptHash[:len(bcryptHash)-1] + "!", argonHash[:len(argonHash)-1]} {
		if passwordhash.IsValid(hash) {
			t.Fatal("malformed stored hash accepted")
		}
	}
}
