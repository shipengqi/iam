package service_test

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestValidatePasswordStrong(t *testing.T) {
	p := service.DefaultPasswordPolicy()
	if err := service.ValidatePassword("Str0ng!Pass", p); err != nil {
		t.Fatalf("strong password rejected: %v", err)
	}
}

func TestValidatePasswordTooShort(t *testing.T) {
	err := service.ValidatePassword("Ab1!", service.DefaultPasswordPolicy())
	if err == nil || err.Code != response.CodeValidation {
		t.Fatalf("expected validation error, got %v", err)
	}
	if !strings.Contains(err.Message, "length") {
		t.Fatalf("message = %q", err.Message)
	}
}

func TestValidatePasswordMissingComplexity(t *testing.T) {
	// NIST 默认关闭复杂度；只有租户显式开启时才按字符类别拒绝。
	p := service.DefaultPasswordPolicy()
	p.RequireUpper, p.RequireLower, p.RequireDigit, p.RequireSymbol = true, true, true, true
	cases := []string{
		"alllowercase1!", // 缺大写
		"ALLUPPERCASE1!", // 缺小写
		"NoDigitsHere!!",  // 缺数字
		"NoSymbol12345",   // 缺符号
	}
	for _, pw := range cases {
		err := service.ValidatePassword(pw, p)
		if err == nil {
			t.Errorf("%q incorrectly accepted", pw)
		}
	}
}

func TestDefaultPasswordPolicyAcceptsLongPassphrase(t *testing.T) {
	if err := service.ValidatePassword("correct-horse-battery-staple", service.DefaultPasswordPolicy()); err != nil {
		t.Fatalf("long passphrase rejected by default policy: %v", err)
	}
}

func TestValidatePasswordLeakedDictionary(t *testing.T) {
	// 关闭复杂度要求，仅测泄露字典命中
	p := service.PasswordPolicy{MinLength: 1, MaxLength: 128, CheckLeaked: true}
	err := service.ValidatePassword("123456", p)
	if err == nil || !strings.Contains(err.Message, "leaked") {
		t.Fatalf("leaked password should be rejected, got %v", err)
	}

	// 关闭泄露检测后应通过
	p.CheckLeaked = false
	if err := service.ValidatePassword("123456", p); err != nil {
		t.Fatalf("with check disabled should pass: %v", err)
	}
}

func TestValidatePasswordNotInDictionary(t *testing.T) {
	p := service.PasswordPolicy{MinLength: 1, MaxLength: 128, CheckLeaked: true}
	if err := service.ValidatePassword("Xy9#unique-passphrase", p); err != nil {
		t.Fatalf("unique password should pass: %v", err)
	}
}

func TestValidatePasswordChineseLength(t *testing.T) {
	// 中文按 rune 计数，不应因字节数误判长度
	p := service.DefaultPasswordPolicy()
	p.RequireUpper = false
	p.RequireLower = false
	p.RequireDigit = false
	p.RequireSymbol = false
	p.CheckLeaked = false
	if err := service.ValidatePassword("密码密码密码", p); err == nil {
		t.Fatal("6 chinese chars (6 runes) should fail min length 8")
	}
	if err := service.ValidatePassword("密码密码密码密码", p); err != nil {
		t.Fatalf("8 chinese chars (8 runes) should pass: %v", err)
	}
}

func TestHashAndVerify(t *testing.T) {
	hash, err := service.HashPassword("Str0ng!Pass123")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, passwordhash.Prefix) {
		t.Fatalf("unexpected password hash prefix: %s", hash[:16])
	}
	if !service.VerifyPassword("Str0ng!Pass123", hash) {
		t.Fatal("correct password should verify")
	}
	if service.VerifyPassword("wrong", hash) {
		t.Fatal("wrong password should not verify")
	}
	if service.NeedsRehash(hash) {
		t.Fatal("fresh bcrypt cost 12 hash should not need rehash")
	}
}

func TestHashAcceptsLongAndMultibytePasswords(t *testing.T) {
	for _, password := range []string{
		strings.Repeat("A", 125) + "a1!",
		strings.Repeat("汉", 40) + "a1!",
	} {
		hash, err := service.HashPassword(password)
		if err != nil {
			t.Fatalf("HashPassword(len=%d bytes=%d): %v", len([]rune(password)), len(password), err)
		}
		if !service.VerifyPassword(password, hash) {
			t.Fatalf("VerifyPassword failed for len=%d bytes=%d", len([]rune(password)), len(password))
		}
	}
}

func TestNeedsRehashForWeakHash(t *testing.T) {
	// bcrypt cost 4 的哈希需要升级
	weakHash := "$2a$04$N accompanied" // 无效哈希应返回 true
	if !service.NeedsRehash(weakHash) {
		t.Fatal("invalid hash should need rehash")
	}
}
