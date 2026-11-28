package sms

import (
	"context"
	"sync"
)

// NoopSender 不实际发送短信，记录调用以便测试与本地开发。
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

var _ Sender = (*NoopSender)(nil)
