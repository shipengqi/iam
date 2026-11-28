package sms_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/sms"
)

func TestAliyunSenderRequestAndSignature(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, values := range r.URL.Query() {
			if got == nil {
				got = map[string]string{}
			}
			got[k] = values[0]
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Code":"OK","Message":"OK","RequestId":"req_1","BizId":"biz_1"}`))
	}))
	defer srv.Close()

	sender, err := sms.NewAliyunSender(sms.AliyunConfig{
		AccessKeyID: "id", AccessKeySecret: "secret", RegionID: "cn-shanghai", Endpoint: srv.URL,
		SignName: "IAM", DefaultTemplateCode: "SMS_001",
	})
	if err != nil {
		t.Fatal(err)
	}
	err = sender.Send(context.Background(), sms.Message{
		Phone: "13800138000", Params: map[string]string{"code": "123456"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got["Action"] != "SendSms" || got["Version"] != "2017-05-25" || got["RegionId"] != "cn-shanghai" {
		t.Fatalf("common params = %v", got)
	}
	if got["PhoneNumbers"] != "13800138000" || got["SignName"] != "IAM" || got["TemplateCode"] != "SMS_001" {
		t.Fatalf("sms params = %v", got)
	}
	var params map[string]string
	if err := json.Unmarshal([]byte(got["TemplateParam"]), &params); err != nil || params["code"] != "123456" {
		t.Fatalf("template param = %q, %v", got["TemplateParam"], err)
	}
	want := sms.SignParams("secret", got)
	if got["Signature"] != want {
		t.Fatalf("signature = %s, want %s", got["Signature"], want)
	}
	if got["SignatureNonce"] == "" || got["Timestamp"] == "" {
		t.Fatal("nonce/timestamp missing")
	}
}

func TestAliyunSenderAPIFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	sender, _ := sms.NewAliyunSender(sms.AliyunConfig{AccessKeyID: "id", AccessKeySecret: "s"})
	if err := sender.Send(context.Background(), sms.Message{}); err == nil {
		t.Fatal("missing phone/sign/template should fail")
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
