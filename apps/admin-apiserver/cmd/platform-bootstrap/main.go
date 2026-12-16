// platform-bootstrap is an explicit operator command, never run by service startup.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"strings"

	"unicode/utf8"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func run() error {
	tid := flag.String("tenant-id", "", "new platform identity domain ID")
	code := flag.String("tenant-code", "", "new platform identity domain code")
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	region := flag.String("region", cfg.Region, "platform identity region; targets must use the same configured topology")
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
	if n := utf8.RuneCountInString(password); n < 12 || n > 256 {
		return fmt.Errorf("initial password must contain 12-256 characters")
	}
	hash, err := passwordhash.Default().Hash(password)
	if err != nil {
		return fmt.Errorf("password hashing failed")
	}
	gdb, err := db.Open(cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		return fmt.Errorf("database connection failed")
	}
	gdb.Logger = logger.Default.LogMode(logger.Silent)
	sqlDB, err := openSQLDB(gdb)
	if err != nil {
		return err
	}
	defer sqlDB.Close()
	return platformauth.New(db.New(gdb)).Initialize(domain.WithSystemCall(context.Background()), platformauth.Bootstrap{TenantID: *tid, TenantCode: *code, UserID: *uid, Username: *username, PasswordHash: string(hash), Region: *region})
}

// openSQLDB 把 gorm 句柄解包成可关闭的 *sql.DB；解包失败必须显式报错，
// 不能在 nil 句柄上 defer Close 导致后续 panic 或掩盖连接问题。
func openSQLDB(gdb *gorm.DB) (*sql.DB, error) {
	if gdb == nil {
		return nil, fmt.Errorf("database connection failed")
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		return nil, fmt.Errorf("database connection failed: %w", err)
	}
	if sqlDB == nil {
		return nil, fmt.Errorf("database connection failed")
	}
	return sqlDB, nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Platform domain, new account and independent grant created; MFA enrollment is required.")
}
