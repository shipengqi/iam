package oidc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// refreshCommitAttempts 限制「回取 → 准备 → 条件提交」的循环次数。
// 同一次请求的并发到达只能短暂重试，不能无限递归，也不能签发第二条分支。
const refreshCommitAttempts = 3

const refreshCommitRetryDelay = 5 * time.Millisecond

// refreshOperation 是一次 Refresh Operation 的唯一生命周期实现：
// 请求绑定、并发、有效期、重放分类、准备、条件提交与结果回取都在这里。
// 存储的原子性差异（进程内 mutex / Redis Lua）留在 refreshCommitState 后面。
type refreshOperation struct {
	store *RedisRefreshStore
}

func (s *RedisRefreshStore) operation() *refreshOperation {
	return &refreshOperation{store: s}
}

func (o *refreshOperation) state() refreshCommitState {
	if o.store.commit == nil {
		o.store.commit = newMemoryCommitBackendWithWriter(o.store.cred)
	}
	return o.store.commit
}

func (o *refreshOperation) unavailable(message string) error {
	return response.NewAPIError(response.CodeStateUnavailable, message, nil)
}

// waitForRetry 让后到的同次请求给先到者一个短暂的提交窗口，并尊重调用方取消。
func (o *refreshOperation) waitForRetry(ctx context.Context) error {
	timer := time.NewTimer(refreshCommitRetryDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// recover 回取同一次提交的结果。绑定、窗口和新记录有效性都在这里重检；
// 存储错误不会被吞掉，也不会在结果缺失时退化成「没有发生过提交」。
func (o *refreshOperation) recover(ctx context.Context, binding refreshBinding) (*TokenResponse, bool, error) {
	result, found, err := o.state().Result(ctx, binding)
	if err != nil {
		return nil, false, o.unavailable("refresh result state unavailable")
	}
	if !found {
		return nil, false, nil
	}
	if result.RequestID != binding.RequestID || result.Fingerprint != binding.Fingerprint ||
		result.OldTokenDigest != binding.digest() {
		return nil, false, ProtocolError("invalid_grant", "refresh request binding mismatch")
	}
	if time.Now().After(result.CommittedAt.Add(ResultRecoveryWindow)) {
		return nil, false, ErrRefreshResultExpired
	}
	if err := o.revalidateResult(ctx, result); err != nil {
		return nil, false, err
	}
	return remainingExpiresIn(result.Prepared.Response, result.Prepared.AccessExpiresAt), true, nil
}

func (o *refreshOperation) revalidateResult(ctx context.Context, result refreshResult) error {
	if err := o.store.gate.Check(ctx, credentialgate.OperationRevalidate, refreshGateFacts(result.Facts)); err != nil {
		return refreshGateError(err)
	}
	// 已提交的结果若已被后继轮换消费，不能把历史凭据重新交付。
	newRec, err := o.store.inspectRecord(ctx, result.NewToken)
	if err != nil {
		if errors.Is(err, errRefreshTokenNotFound) {
			return ErrRefreshSuperseded
		}
		return err
	}
	if newRec.Used || newRec.Revoked || newRec.FamilyID != result.Facts.FamilyID {
		return ErrRefreshSuperseded
	}
	return nil
}

func remainingExpiresIn(responseValue *TokenResponse, at time.Time) *TokenResponse {
	if responseValue == nil {
		return nil
	}
	copyValue := *responseValue
	left := int(time.Until(at).Seconds())
	if left < 0 {
		left = 0
	}
	copyValue.ExpiresIn = left
	return &copyValue
}

// candidate 是尚未消费的旧记录及其当前有效性判定。
// retry=true 表示同次请求的结果可能刚写入，外层的有界循环应重新回取。
func (o *refreshOperation) candidate(ctx context.Context, binding refreshBinding) (*refreshRecord, bool, error) {
	rec, err := o.store.inspectRecord(ctx, binding.Token)
	if err != nil {
		return nil, false, err
	}
	if rec.ExpiresAt.IsZero() || time.Now().After(rec.ExpiresAt) {
		return nil, false, errRefreshTokenNotFound
	}
	if rec.Revoked {
		return nil, false, fmt.Errorf("%w: explicitly revoked", ErrRefreshInvalid)
	}
	if err := o.store.gate.Check(ctx, credentialgate.OperationRefresh, credentialgate.Facts{
		TenantID: rec.TenantID, UserID: rec.UserID, ClientID: rec.ClientID,
		SessionID: rec.SessionID, FamilyID: rec.FamilyID,
		CredentialVersion: rec.CredentialVersion, IssuedAt: rec.IssuedAt,
	}); err != nil {
		return nil, false, refreshGateError(err)
	}
	if rec.Used {
		if rec.RequestID == binding.RequestID && rec.Fingerprint == binding.Fingerprint &&
			binding.RequestID != "" {
			// 同次请求已提交但结果尚未可见：交给外层回取，不签第二条分支。
			return nil, true, nil
		}
		if o.store.revocation != nil && rec.FamilyID != "" {
			if err := o.store.revocation.Revoke(ctx, ScopeForFamilyReplay(rec.TenantID, rec.UserID, rec.FamilyID)); err != nil {
				return nil, false, err
			}
		}
		return nil, false, fmt.Errorf("%w: replay detected", ErrRefreshInvalid)
	}
	return &rec, false, nil
}

// commitInput 把准备阶段的产物交给存储 seam；失败与回滚都留在实现内部。
func (o *refreshOperation) commitInput(ctx context.Context, binding refreshBinding, rec refreshRecord,
	prepare func(string, RefreshFacts) (*TokenResponse, time.Time, error)) (refreshCommitInput, *TokenResponse, time.Time, error) {

	var empty refreshCommitInput
	newToken, err := randomToken()
	if err != nil {
		return empty, nil, time.Time{}, err
	}
	facts := RefreshFacts{
		UserID: rec.UserID, TenantID: rec.TenantID, ClientID: rec.ClientID,
		SessionID: rec.SessionID, FamilyID: rec.FamilyID,
		PolicyVersion: rec.PolicyVersion, CredentialVersion: rec.CredentialVersion,
		Auth: AuthRequest{Scope: rec.Scope, Resource: rec.Resource, RedirectURI: rec.RedirectURI,
			Methods: rec.Methods, AuthTime: rec.AuthTime},
	}
	prepared, accessExpiry, err := prepare(newToken, facts)
	if err != nil {
		return empty, nil, time.Time{}, err
	}
	if prepared == nil {
		return empty, nil, time.Time{}, o.unavailable("refresh token preparation failed")
	}
	remaining := time.Until(rec.ExpiresAt)
	if remaining <= 0 {
		return empty, nil, time.Time{}, errRefreshTokenNotFound
	}
	used := rec
	used.Used = true
	used.UsedAt = time.Now().UTC()
	used.RequestID = binding.RequestID
	used.Fingerprint = binding.Fingerprint
	next := rec
	next.Used = false
	next.Revoked = false
	next.RequestID = ""
	next.Fingerprint = ""
	next.IssuedAt = time.Now().Unix()
	next.ExpiresAt = rec.ExpiresAt
	result := refreshResult{
		RequestID: binding.RequestID, Fingerprint: binding.Fingerprint,
		OldTokenDigest: binding.digest(), NewToken: newToken, Facts: facts,
		Prepared:    preparedRefresh{Response: prepared, AccessExpiresAt: accessExpiry},
		CommittedAt: time.Now().UTC(),
	}
	return refreshCommitInput{
		NewToken: newToken, Used: used, Next: next, Result: result,
		OldTTL: remaining, ResultTTL: ResultRecoveryWindow,
	}, prepared, accessExpiry, nil
}

// Commit 实现「先回取、后准备、条件提交、再回取」的完整 Refresh Operation。
// token 始终是必填的当前 Refresh Token；requestID/fingerprint 为空时退化为
// 普通一次性轮换，不承诺同次结果回取。
func (o *refreshOperation) Commit(ctx context.Context, token, clientID, requestID, fingerprint string,
	prepare func(newToken string, facts RefreshFacts) (*TokenResponse, time.Time, error)) (*TokenResponse, error) {

	s := o.store
	if s == nil || s.cred == nil || token == "" {
		return nil, o.unavailable("refresh store not configured")
	}
	if prepare == nil {
		return nil, errors.New("oidc: refresh prepare callback required")
	}
	if requestID == "" {
		generated, err := randomToken()
		if err != nil {
			return nil, err
		}
		requestID = generated
	}
	binding := refreshBinding{Token: token, ClientID: clientID, RequestID: requestID, Fingerprint: fingerprint}
	state := o.state()

	for attempt := 0; attempt < refreshCommitAttempts; attempt++ {
		if attempt > 0 {
			if err := o.waitForRetry(ctx); err != nil {
				return nil, err
			}
		}
		// 已提交但响应丢失：同 ID + 同参数在窗口内回取同一组凭据。
		if responseValue, found, err := o.recover(ctx, binding); err != nil || found {
			return responseValue, err
		}
		rec, retry, err := o.candidate(ctx, binding)
		if err != nil {
			return nil, err
		}
		if retry {
			continue
		}
		lease, err := state.Acquire(ctx, binding, ResultRecoveryWindow)
		if err != nil {
			return nil, o.unavailable("refresh commit state unavailable")
		}
		if lease != leaseAcquired {
			// 同次或不同次并发：只回取自己的结果，不签竞争分支。
			continue
		}
		input, prepared, accessExpiry, err := o.commitInput(ctx, binding, *rec, prepare)
		if err != nil {
			_ = state.Release(ctx, binding)
			return nil, err
		}
		if err := state.Seed(ctx, binding, *rec, input.OldTTL); err != nil {
			_ = state.Release(ctx, binding)
			return nil, o.unavailable("refresh commit state unavailable")
		}
		outcome, err := state.Commit(ctx, binding, input)
		if err != nil {
			// 提交结果未知时先回取同次记录，不直接断言未提交或攻击重放。
			if responseValue, found, recoverErr := o.recover(ctx, binding); recoverErr == nil && found {
				return responseValue, nil
			}
			_ = state.Release(ctx, binding)
			return nil, o.unavailable("refresh commit failed")
		}
		switch outcome {
		case commitOK:
			return remainingExpiresIn(prepared, accessExpiry), nil
		case commitRace:
			continue
		case commitNotFound, commitReplay, commitConflict:
			_ = state.Release(ctx, binding)
			if outcome == commitReplay && rec.FamilyID != "" && s.revocation != nil {
				if err := s.revocation.Revoke(ctx, ScopeForFamilyReplay(rec.TenantID, rec.UserID, rec.FamilyID)); err != nil {
					return nil, err
				}
			}
			if outcome == commitConflict {
				return nil, ErrRefreshConflict
			}
			return nil, fmt.Errorf("%w: replay detected", ErrRefreshInvalid)
		default:
			return nil, o.unavailable("refresh commit unavailable")
		}
	}
	return nil, ErrRefreshConflict
}

// Rotate 是 consume-first 轮换：原子消费后检查当前有效性与重放，再写入 used
// 标记和新 token。它与 Commit 共用同一个 Refresh Operation 实现及其分类规则。
func (o *refreshOperation) Rotate(ctx context.Context, token string) (newToken, userID, tenantID, clientID, sessionID string, policyVersion, credentialVersion int64, err error) {
	zero := func(e error) (string, string, string, string, string, int64, int64, error) {
		return "", "", "", "", "", 0, 0, e
	}
	s := o.store
	if s == nil || s.cred == nil {
		return zero(o.unavailable("refresh store not configured"))
	}
	if token == "" {
		return zero(fmt.Errorf("%w: token required", ErrRefreshInvalid))
	}
	key := refreshTokenKey(token)
	var rec refreshRecord
	if err := s.cred.Take(ctx, key, &rec).Resolve(refreshPolicy); err != nil {
		return zero(err)
	}
	if rec.ExpiresAt.IsZero() || time.Now().After(rec.ExpiresAt) {
		return zero(errRefreshTokenNotFound)
	}
	ctx = domain.WithCredentialVersion(ctx, rec.CredentialVersion)
	ctx = withAuthorization(ctx, AuthRequest{Scope: rec.Scope, Resource: rec.Resource, RedirectURI: rec.RedirectURI})
	if err := s.gate.Check(ctx, credentialgate.OperationRefresh, credentialgate.Facts{
		TenantID: rec.TenantID, UserID: rec.UserID, ClientID: rec.ClientID,
		SessionID: rec.SessionID, FamilyID: rec.FamilyID,
		CredentialVersion: rec.CredentialVersion, IssuedAt: rec.IssuedAt,
	}); err != nil {
		return zero(refreshGateError(err))
	}
	// 按 ADR-0006 只终止当前 family，绝不递增账号代际或影响其他设备。
	if rec.Revoked {
		return zero(fmt.Errorf("%w: explicitly revoked", ErrRefreshInvalid))
	}
	if rec.Used {
		if s.revocation != nil && rec.FamilyID != "" {
			if err := s.revocation.Revoke(ctx, ScopeForFamilyReplay(rec.TenantID, rec.UserID, rec.FamilyID)); err != nil {
				return zero(err)
			}
		}
		return zero(fmt.Errorf("%w: replay detected", ErrRefreshInvalid))
	}
	used := rec
	used.Used = true
	used.UsedAt = time.Now().UTC()
	remaining := time.Until(rec.ExpiresAt)
	if remaining <= 0 {
		return zero(errRefreshTokenNotFound)
	}
	if err := s.cred.Issue(ctx, key, used, remaining); err != nil {
		return zero(err)
	}
	newToken, err = randomToken()
	if err != nil {
		return zero(err)
	}
	// 新 token 是「撤销后重新签发」语义：issuedAt 取当前时间。
	if err := s.Save(WithRefreshFamily(ctx, rec.FamilyID), newToken, rec.UserID, rec.TenantID, rec.ClientID, rec.SessionID,
		rec.PolicyVersion, time.Now().Unix(), remaining); err != nil {
		return zero(err)
	}
	return newToken, rec.UserID, rec.TenantID, rec.ClientID, rec.SessionID, rec.PolicyVersion, rec.CredentialVersion, nil
}
