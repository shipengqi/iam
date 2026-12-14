package sms_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/sms"
)

// aliyunTestPercentEncode 独立实现阿里云 RPC 的 percent-encoding，
// 不复用被测包内部函数，避免“签名和校验同时错”互相掩盖。
func aliyunTestPercentEncode(s string) string {
	encoded := url.QueryEscape(s)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

// aliyunTestSign 按官方公式重算签名：
// base64(HMAC-SHA1(secret+"&", METHOD&percentEncode("/")&percentEncode(canonicalizedQueryString)))
func aliyunTestSign(method, secret string, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		if k != "Signature" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, aliyunTestPercentEncode(k)+"="+aliyunTestPercentEncode(params[k]))
	}
	stringToSign := method + "&" + aliyunTestPercentEncode("/") + "&" + aliyunTestPercentEncode(strings.Join(parts, "&"))
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// TestAliyunSenderPostsSignedFormBody 覆盖 CORE-02：
// 必须带上 AccessKeyId、SignatureVersion 为 1.0，并用 POST 表单体提交（手机号/验证码不进 URL）。
func TestAliyunSenderPostsSignedFormBody(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotQuery  string
		gotCT     string
		gotForm   map[string]string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotCT = r.Header.Get("Content-Type")
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		gotForm = map[string]string{}
		for k := range r.PostForm {
			gotForm[k] = r.PostForm.Get(k)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Code":"OK","Message":"OK","RequestId":"req_1","BizId":"biz_1"}`))
	}))
	defer srv.Close()

	sender, err := sms.NewAliyunSender(sms.AliyunConfig{
		AccessKeyID: "testid", AccessKeySecret: "secret", RegionID: "cn-shanghai", Endpoint: srv.URL,
		SignName: "IAM", DefaultTemplateCode: "SMS_001",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(context.Background(), sms.Message{
		Phone: "13800138000", Params: map[string]string{"code": "123456"},
	}); err != nil {
		t.Fatal(err)
	}

	if gotMethod != http.MethodPost {
		t.Fatalf("method = %s, want POST", gotMethod)
	}
	if !strings.HasPrefix(gotCT, "application/x-www-form-urlencoded") {
		t.Fatalf("content-type = %q", gotCT)
	}
	// 敏感参数必须走请求体，不能出现在 URL 查询串里。
	if gotQuery != "" {
		t.Fatalf("query string should be empty, got %q", gotQuery)
	}
	if gotPath != "/" {
		t.Fatalf("path = %q, want /", gotPath)
	}
	if strings.Contains(srv.URL, "13800138000") {
		t.Fatal("unreachable")
	}

	// 必填公共参数：AccessKeyId 缺失会被阿里云拒绝，SignatureVersion 只接受 1.0。
	if gotForm["AccessKeyId"] != "testid" {
		t.Fatalf("AccessKeyId = %q, want testid", gotForm["AccessKeyId"])
	}
	if gotForm["SignatureVersion"] != "1.0" {
		t.Fatalf("SignatureVersion = %q, want 1.0", gotForm["SignatureVersion"])
	}
	if gotForm["SignatureMethod"] != "HMAC-SHA1" {
		t.Fatalf("SignatureMethod = %q", gotForm["SignatureMethod"])
	}
	if gotForm["Action"] != "SendSms" || gotForm["Version"] != "2017-05-25" || gotForm["RegionId"] != "cn-shanghai" {
		t.Fatalf("common params = %v", gotForm)
	}
	if gotForm["PhoneNumbers"] != "13800138000" || gotForm["SignName"] != "IAM" || gotForm["TemplateCode"] != "SMS_001" {
		t.Fatalf("sms params = %v", gotForm)
	}
	var params map[string]string
	if err := json.Unmarshal([]byte(gotForm["TemplateParam"]), &params); err != nil || params["code"] != "123456" {
		t.Fatalf("template param = %q, %v", gotForm["TemplateParam"], err)
	}
	if gotForm["SignatureNonce"] == "" || gotForm["Timestamp"] == "" {
		t.Fatal("nonce/timestamp missing")
	}

	// 签名必须覆盖实际发送的全部参数，且按 POST 语义计算。
	if gotForm["Signature"] == "" {
		t.Fatal("signature missing")
	}
	if want := aliyunTestSign(http.MethodPost, "secret", gotForm); gotForm["Signature"] != want {
		t.Fatalf("signature = %s, want %s", gotForm["Signature"], want)
	}
	// 用 GET 语义重算必然不同：签名里包含了 HTTP 方法，方法写错就发不出去。
	if gotForm["Signature"] == aliyunTestSign(http.MethodGet, "secret", gotForm) {
		t.Fatal("signature must depend on HTTP method")
	}
}

func TestAliyunSenderAPIFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		_, _ = w.Write([]byte(`{"Code":"InvalidSign","Message":"signature mismatch","RequestId":"req_2"}`))
	}))
	defer srv.Close()
	sender, err := sms.NewAliyunSender(sms.AliyunConfig{
		AccessKeyID: "id", AccessKeySecret: "secret", Endpoint: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = sender.Send(context.Background(), sms.Message{
		Phone: "13800138000", SignName: "IAM", TemplateCode: "SMS_001",
	})
	if err == nil || !strings.Contains(err.Error(), "InvalidSign") {
		t.Fatalf("error = %v", err)
	}
}

func TestAliyunSenderHTTPFailureAndBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gateway down", http.StatusBadGateway)
	}))
	defer srv.Close()
	sender, _ := sms.NewAliyunSender(sms.AliyunConfig{AccessKeyID: "id", AccessKeySecret: "s", Endpoint: srv.URL})
	err := sender.Send(context.Background(), sms.Message{Phone: "1", SignName: "S", TemplateCode: "T"})
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("error = %v", err)
	}
}

func TestAliyunSenderValidation(t *testing.T) {
	if _, err := sms.NewAliyunSender(sms.AliyunConfig{}); err == nil {
		t.Fatal("missing access key should fail")
	}
	if _, err := sms.NewAliyunSender(sms.AliyunConfig{AccessKeyID: "id"}); err == nil {
		t.Fatal("missing access secret should fail")
	}
	sender, _ := sms.NewAliyunSender(sms.AliyunConfig{AccessKeyID: "id", AccessKeySecret: "s"})
	if err := sender.Send(context.Background(), sms.Message{}); err == nil {
		t.Fatal("missing phone/sign/template should fail")
	}
}

func TestDiscardSender(t *testing.T) {
	var sender sms.Sender = sms.DiscardSender{}
	if err := sender.Send(context.Background(), sms.Message{Phone: "1", SignName: "S", TemplateCode: "T"}); err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(context.Background(), sms.Message{}); err == nil {
		t.Fatal("discard sender should still validate")
	}
}

func TestNoopSender(t *testing.T) {
	sender := &sms.NoopSender{}
	if err := sender.Send(context.Background(), sms.Message{Phone: "1", SignName: "S", TemplateCode: "T"}); err != nil {
		t.Fatal(err)
	}
	if sender.Count() != 1 {
		t.Fatalf("count = %d", sender.Count())
	}
	if err := sender.Send(context.Background(), sms.Message{}); err == nil {
		t.Fatal("noop should still validate")
	}
}

func TestSignParamsIgnoresExistingSignature(t *testing.T) {
	params := map[string]string{"A": "1", "Signature": "old"}
	a := sms.SignParams("secret", params)
	params["Signature"] = "new"
	if a != sms.SignParams("secret", params) {
		t.Fatal("existing Signature must not affect computation")
	}
	if len(a) != 28 { // base64(HMAC-SHA1) 固定 28 字符
		t.Fatalf("signature length = %d (%s)", len(a), a)
	}
}

// TestSignParamsForMethodKnownVector 锁定签名算法：固定参数 + 固定密钥的期望值，
// 防止后续重构悄悄改掉 StringToSign 的拼装方式。
func TestSignParamsForMethodKnownVector(t *testing.T) {
	params := map[string]string{
		"AccessKeyId":      "testid",
		"Action":           "SendSms",
		"Format":           "JSON",
		"PhoneNumbers":     "13800138000",
		"RegionId":         "cn-hangzhou",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureNonce":   "abc123",
		"SignatureVersion": "1.0",
		"SignName":         "IAM",
		"TemplateCode":     "SMS_001",
		"Timestamp":        "2026-12-13T09:00:00Z",
		"Version":          "2017-05-25",
	}
	cases := []struct {
		method string
		want   string
	}{
		{http.MethodPost, "4yHWQpZGetvu7pRCApeKggU5nl4="},
		{http.MethodGet, "KfRbfAG6Q1XqAiQkKR+s/o/z6MM="},
	}
	for _, c := range cases {
		if got := sms.SignParamsForMethod(c.method, "secret", params); got != c.want {
			t.Fatalf("%s signature = %s, want %s", c.method, got, c.want)
		}
	}
	// 小写方法名同样有效，避免调用方传入 "post" 时静默签错。
	if got := sms.SignParamsForMethod("post", "secret", params); got != cases[0].want {
		t.Fatalf("lowercase method signature = %s", got)
	}
	// SignParams 保持 GET 语义（历史行为）。
	if got := sms.SignParams("secret", params); got != cases[1].want {
		t.Fatalf("SignParams signature = %s", got)
	}
}
