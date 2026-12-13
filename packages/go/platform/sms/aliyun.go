package sms

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	aliyunAction           = "SendSms"
	aliyunVersion          = "2017-05-25"
	aliyunSignatureVersion = "1.0"
	aliyunSignatureMethod  = "HMAC-SHA1"
	aliyunDefaultEndpoint  = "https://dysmsapi.aliyuncs.com"
	aliyunResponseMaxBytes = 1 << 20
)

// AliyunConfig 阿里云短信客户端配置。Endpoint 留空使用公网地址，测试可指向 httptest 服务。
type AliyunConfig struct {
	AccessKeyID         string
	AccessKeySecret     string
	RegionID            string
	Endpoint            string
	SignName            string // 默认签名，Message.SignName 为空时使用
	DefaultTemplateCode string // 默认模板，Message.TemplateCode 为空时使用
	Client              *http.Client
}

// AliyunSender 使用阿里云 RPC 签名直连 dysmsapi，无额外 SDK 依赖。
type AliyunSender struct {
	cfg    AliyunConfig
	client *http.Client
}

func NewAliyunSender(cfg AliyunConfig) (*AliyunSender, error) {
	if cfg.AccessKeyID == "" || cfg.AccessKeySecret == "" {
		return nil, fmt.Errorf("sms: aliyun access key required")
	}
	if cfg.RegionID == "" {
		cfg.RegionID = "cn-hangzhou"
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = aliyunDefaultEndpoint
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &AliyunSender{cfg: cfg, client: client}, nil
}

// Send 发送短信；阿里云返回 Code != OK 时视为失败。
// 参数以签名后的 POST 表单体提交，避免手机号与验证码出现在 URL 中。
func (s *AliyunSender) Send(ctx context.Context, msg Message) error {
	if msg.SignName == "" {
		msg.SignName = s.cfg.SignName
	}
	if msg.TemplateCode == "" {
		msg.TemplateCode = s.cfg.DefaultTemplateCode
	}
	if err := msg.Validate(); err != nil {
		return err
	}
	params := map[string]string{}
	if len(msg.Params) > 0 {
		encoded, err := json.Marshal(msg.Params)
		if err != nil {
			return err
		}
		params["TemplateParam"] = string(encoded)
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return err
	}
	// AccessKeyId 是阿里云 RPC 的必填公共参数，缺失会被拒绝为 InvalidAccessKeyId.NotFound。
	params["AccessKeyId"] = s.cfg.AccessKeyID
	params["Action"] = aliyunAction
	params["Version"] = aliyunVersion
	params["Format"] = "JSON"
	params["RegionId"] = s.cfg.RegionID
	params["PhoneNumbers"] = msg.Phone
	params["SignName"] = msg.SignName
	params["TemplateCode"] = msg.TemplateCode
	params["SignatureMethod"] = aliyunSignatureMethod
	params["SignatureVersion"] = aliyunSignatureVersion
	params["SignatureNonce"] = hex.EncodeToString(nonceBytes)
	params["Timestamp"] = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	params["Signature"] = SignParamsForMethod(http.MethodPost, s.cfg.AccessKeySecret, params)

	formBody := encodeParams(params)
	requestURL := strings.TrimSuffix(s.cfg.Endpoint, "/") + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, strings.NewReader(formBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, aliyunResponseMaxBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("sms: aliyun http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var result struct {
		Code      string `json:"Code"`
		Message   string `json:"Message"`
		RequestID string `json:"RequestId"`
		BizID     string `json:"BizId"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("sms: decode aliyun response: %w", err)
	}
	if result.Code != "OK" {
		return fmt.Errorf("sms: aliyun %s: %s (request %s)", result.Code, result.Message, result.RequestID)
	}
	return nil
}

// SignParams 按阿里云 RPC 签名 v1.0 计算 GET 请求的 Signature；params 中已有的 Signature 会被忽略。
func SignParams(secret string, params map[string]string) string {
	return SignParamsForMethod(http.MethodGet, secret, params)
}

// SignParamsForMethod 按阿里云 RPC 签名 v1.0 计算 Signature。
// StringToSign 为 METHOD&percentEncode("/")&percentEncode(规范化查询串)，
// 因此 HTTP 方法必须与真实发送方法一致；params 中已有的 Signature 会被忽略。
func SignParamsForMethod(method, secret string, params map[string]string) string {
	copied := make(map[string]string, len(params))
	for k, v := range params {
		if k != "Signature" {
			copied[k] = v
		}
	}
	keys := make([]string, 0, len(copied))
	for k := range copied {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, percentEncode(k)+"="+percentEncode(copied[k]))
	}
	canonicalized := strings.Join(parts, "&")
	stringToSign := strings.ToUpper(method) + "&" + percentEncode("/") + "&" + percentEncode(canonicalized)
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// encodeParams 生成表单体；与签名规范一致地对空格、星号、波浪号编码。
func encodeParams(params map[string]string) string {
	values := url.Values{}
	for k, v := range params {
		values.Set(k, v)
	}
	return strings.ReplaceAll(values.Encode(), "+", "%20")
}

func percentEncode(s string) string {
	encoded := url.QueryEscape(s)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

var _ Sender = (*AliyunSender)(nil)
