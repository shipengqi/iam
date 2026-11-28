// Package sms 提供短信发送抽象与阿里云短信服务（SendSms）实现。
package sms

import (
	"context"
	"fmt"
)

// Message 短信请求。Params 对应阿里云 TemplateParam 的 JSON 键值。
type Message struct {
	Phone        string
	SignName     string
	TemplateCode string
	Params       map[string]string
}

// Sender 短信发送接口，便于测试与替换厂商。
type Sender interface {
	Send(ctx context.Context, msg Message) error
}

// Validate 校验短信必填字段。
func (m Message) Validate() error {
	if m.Phone == "" || m.SignName == "" || m.TemplateCode == "" {
		return fmt.Errorf("sms: phone/sign_name/template_code required")
	}
	return nil
}
