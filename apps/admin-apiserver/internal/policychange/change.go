// Package policychange 收口"策略变更 → 递增版本号 → 广播失效"的唯一编排。
//
// 设计边界（ARCHITECTURE §6.3）：任何会改变鉴权结论的写操作（组织树、
// 角色绑定、权限、ABAC 策略）都必须经本模块，保证：
//   1. tenant.policy_version 原子递增（版本对账可用）；
//   2. MQ policy.changed 携带真实 version（不再是硬编码 1）；
//   3. 递增与广播是同一次调用，写路径无法只做其中一件。
//
// 发布失败不回滚业务写（策略变更本身已落库），但记 warn——各 auth 实例
// 还有 30s TTL 兜底，以及下一次版本对账。
package policychange

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// VersionBumper 原子递增租户策略版本并返回新值（由 tenant repository 实现）。
type VersionBumper interface {
	BumpPolicyVersion(ctx context.Context, tenantID string) (int64, error)
}

// EventPublisher 广播策略变更事件。
type EventPublisher interface {
	Publish(ctx context.Context, topic string, event mq.Event) error
}

// Service 是策略变更的唯一入口。
type Service struct {
	bumper VersionBumper
	pub    EventPublisher
}

func New(bumper VersionBumper, pub EventPublisher) *Service {
	return &Service{bumper: bumper, pub: pub}
}

// Bump 递增版本并广播。affected 可带 userID / roleID / orgID 等变更对象。
// 返回递增后的版本号，便于调用方断言。
func (s *Service) Bump(ctx context.Context, tenantID string, affected ...string) (int64, error) {
	if s == nil || s.bumper == nil || tenantID == "" {
		return 0, fmt.Errorf("policychange: service or tenant missing")
	}
	version, err := s.bumper.BumpPolicyVersion(ctx, tenantID)
	if err != nil {
		return 0, fmt.Errorf("policychange: bump version: %w", err)
	}
	if s.pub == nil {
		return version, nil
	}
	payload, err := json.Marshal(mq.PolicyChangedPayload{
		TenantID: tenantID, Version: version, Affected: affected, Reload: true,
	})
	if err != nil {
		return version, fmt.Errorf("policychange: marshal payload: %w", err)
	}
	if err := s.pub.Publish(ctx, "policy", mq.Event{
		Type: mq.EventPolicyChanged, TenantID: tenantID, Payload: payload,
	}); err != nil {
		// 业务写已落库，不回滚；记 warn 让运维看到广播失败。
		slog.Warn("policychange: publish failed", "error", err, "tenant", tenantID, "version", version)
	}
	return version, nil
}
