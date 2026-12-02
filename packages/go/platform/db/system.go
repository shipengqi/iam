package db

import (
	"context"

	"github.com/iam-platform/iam/packages/go/domain"
	"gorm.io/gorm"
)

// WithinSystem 是平台级写事务的单一配方：标记系统豁免、校验豁免原因、在同一
// 事务内取出带原因的系统 Query 句柄，并把错误原样交还调用方。
//
// 调用方只提供 reason 与回调，不再各自重复 WithSystemCall → Within → System
// → Query；db.System 的错误在这里直接传播，不会被吞成零值 spec。
func (s *Store) WithinSystem(ctx context.Context, reason string, fn func(context.Context, *gorm.DB) error) error {
	sysCtx := domain.WithSystemCall(ctx)
	spec, err := System(reason)
	if err != nil {
		return err
	}
	return s.Within(sysCtx, nil, func(txctx context.Context) error {
		q, err := s.Query(txctx, spec)
		if err != nil {
			return err
		}
		return fn(txctx, q)
	})
}
