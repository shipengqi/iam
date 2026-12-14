package sms

import (
	"context"
	"sync"
)

// DiscardSender 不实际发送也不保留短信，用于生产/开发环境的无 Provider 回退。
type DiscardSender struct{}

func (DiscardSender) Send(_ context.Context, msg Message) error {
	return msg.Validate()
}

// NoopSender 不实际发送短信，记录调用以便测试断言；仅用于测试，生产回退请用
// DiscardSender，避免短信正文与验证码等敏感内容常驻内存。
type NoopSender struct {
	mu       sync.Mutex
	Messages []Message
}

func (s *NoopSender) Send(_ context.Context, msg Message) error {
	if err := msg.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	s.Messages = append(s.Messages, msg)
	s.mu.Unlock()
	return nil
}

func (s *NoopSender) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.Messages)
}

var (
	_ Sender = DiscardSender{}
	_ Sender = (*NoopSender)(nil)
)
