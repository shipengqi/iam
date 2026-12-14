package httpmiddleware

import (
	"errors"
	"io"
	"net/http"
)

// MaxJSONBodyBytes 是全部 JSON 端点共用的请求体上限（1 MiB）。
//
// 上限只表达「一个端点接受多大的 JSON」，不表达业务约束。所有解码入口
// （httpsurface.DecodeJSON、联邦适配器里直接读 body 的协议）都从这里取，
// 避免每个 handler 各自决定要不要限制，也避免漏掉某个入口。
const MaxJSONBodyBytes = 1 << 20

// LimitBody 把请求体包成带上限的 reader：读超上限后返回 *http.MaxBytesError。
//
// 这里用 nil ResponseWriter 是有意的：超限要在解码入口变成 400，而不是让
// server 层在写响应时才发现 body 太大（那时已经读过并可能已写响应头）。
func LimitBody(body io.ReadCloser) io.ReadCloser {
	if body == nil {
		return http.NoBody
	}
	return http.MaxBytesReader(nil, body, MaxJSONBodyBytes)
}

// IsBodyTooLarge 判断错误是否由 LimitBody 的上限触发，供调用方把
// 「请求体超限」与「JSON 语法错误」映射成不同文案（两者都是 400）。
func IsBodyTooLarge(err error) bool {
	var tooLarge *http.MaxBytesError
	// 类型断言成功但值为 nil 说明调用方拿到的是 typed-nil，不是真错误。
	return errors.As(err, &tooLarge) && tooLarge != nil
}
