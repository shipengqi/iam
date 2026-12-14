package httpmiddleware

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestLimitBodyEnforcesMaxJSONBodyBytes 守护共享的请求体上限：
// 解码入口与适配器都从这里取同一个数字，边界必须在两处一致。
func TestLimitBodyEnforcesMaxJSONBodyBytes(t *testing.T) {
	atLimit := strings.NewReader(strings.Repeat("a", MaxJSONBodyBytes))
	read, err := io.ReadAll(LimitBody(io.NopCloser(atLimit)))
	if err != nil {
		t.Fatalf("body at the limit must be readable: %v", err)
	}
	if len(read) != MaxJSONBodyBytes {
		t.Fatalf("read %d bytes, want %d", len(read), MaxJSONBodyBytes)
	}

	overLimit := strings.NewReader(strings.Repeat("a", MaxJSONBodyBytes+1))
	_, err = io.ReadAll(LimitBody(io.NopCloser(overLimit)))
	if !IsBodyTooLarge(err) {
		t.Fatalf("error = %v, want a *http.MaxBytesError", err)
	}
}

// TestLimitBodyHandlesMissingBody 守护 nil body：GET 之类没有请求体的调用
// 不能因为包了一层 reader 就 panic。
func TestLimitBodyHandlesMissingBody(t *testing.T) {
	body := LimitBody(nil)
	defer body.Close()
	if _, err := body.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read = %v, want io.EOF", err)
	}
}

// TestIsBodyTooLargeIgnoresOtherErrors 守护分类：语法错误不能被当成超限，
// 否则调用方会把「格式不对」报成「body 太大」。
func TestIsBodyTooLargeIgnoresOtherErrors(t *testing.T) {
	if IsBodyTooLarge(io.ErrUnexpectedEOF) {
		t.Fatal("io.ErrUnexpectedEOF is not a body-size error")
	}
	var maxErr *http.MaxBytesError
	if IsBodyTooLarge(maxErr) {
		t.Fatal("a nil *http.MaxBytesError is not a body-size error")
	}
}
