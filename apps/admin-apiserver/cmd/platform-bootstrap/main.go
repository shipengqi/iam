// platform-bootstrap is an explicit operator command, never run by service startup.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm/logger"
)

func run() error {
	tid := flag.String("tenant-id", "", "new platform identity domain ID")
	code := flag.String("tenant-code", "", "new platform identity domain code")
	region := flag.String("region", os.Getenv("AUTH_REGION"), "platform identity region; targets must use the same configured topology")
	uid := flag.String("user-id", "", "new platform account ID")
	username := flag.String("username", "", "new platform account username")
	passwordFile := flag.String("password-file", "", "0600 file containing the initial password")
	flag.Parse()
	info, err := os.Stat(*passwordFile)
	if err != nil {
		return fmt.Errorf("password file cannot be read")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("password file must be private (0600)")
	}
	raw, err := os.ReadFile(*passwordFile)
	if err != nil {
		return fmt.Errorf("password file cannot be read")
	}
	password := strings.TrimRight(string(raw), "\r\n")
	if len(password) < 12 || len(password) > 72 {
		return fmt.Errorf("initial password must contain 12-72 bytes")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return fmt.Errorf("password hashing failed")
	}
	driver := os.Getenv("DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	if os.Getenv("DB_DSN") == "" {
		return fmt.Errorf("DB_DSN is required")
	}
	gdb, err := db.Open(driver, os.Getenv("DB_DSN"))
	if err != nil {
		return fmt.Errorf("database connection failed")
	}
	gdb.Logger = logger.Default.LogMode(logger.Silent)
	sqlDB, _ := gdb.DB()
	defer sqlDB.Close()
	return platformauth.New(db.New(gdb)).Initialize(domain.WithSystemCall(context.Background()), platformauth.Bootstrap{TenantID: *tid, TenantCode: *code, UserID: *uid, Username: *username, PasswordHash: string(hash), Region: *region})
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Platform domain, new account and independent grant created; MFA enrollment is required.")
}
