package main

import (
	"testing"

	"gorm.io/gorm"
)

// gdb.DB() 失败时必须返回错误，不能带着 nil 句柄继续 defer Close（ADMIN-30）。
func TestOpenSQLDBRejectsUnusableHandle(t *testing.T) {
	if sqlDB, err := openSQLDB(&gorm.DB{Config: &gorm.Config{}}); err == nil || sqlDB != nil {
		t.Fatalf("expected error for unusable gorm handle, got db=%v err=%v", sqlDB, err)
	}
	if sqlDB, err := openSQLDB(nil); err == nil || sqlDB != nil {
		t.Fatalf("expected error for nil gorm handle, got db=%v err=%v", sqlDB, err)
	}
}
