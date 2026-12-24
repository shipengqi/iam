package oidc

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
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
	// RFC 9449 §5：纵深防御，即便绕过 Flow 直接调 Commit，DPoP 绑定的 refresh
	// token 也必须携带匹配原公钥的证明。
	if rec.CNFJKT != "" {
		dpopJKT := DPoPJKTFromContext(ctx)
		if dpopJKT == "" || subtle.ConstantTimeCompare([]byte(rec.CNFJKT), []byte(dpopJKT)) != 1 {
			return nil, false, ProtocolError("invalid_dpop_proof", "DPoP proof does not match bound refresh token key")
		}
	}
	// 必须携带原授权绑定的 scope/resource/grant：门禁在 Audience 为空时会回落到
	// 部署级受众（AUTH_RESOURCE_AUDIENCE），而业务应用注册的受众是 iam-userinfo，
	// 缺失这些事实会让每次 refresh 被误判为 invalid_target 并直接 401。
	if err := o.store.gate.Check(ctx, credentialgate.OperationRefresh, refreshGrantFacts(rec)); err != nil {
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
			Methods: rec.Methods, UserVerified: rec.UserVerified, AuthTime: rec.AuthTime, CNFJKT: rec.CNFJKT},
	}
	prepared, accessExpiry, err := prepare(newToken, facts)
	if err != nil {
		return empty, nil, time.Time{}, err
	}
	if prepared == nil {
		return empty, nil, time.Time{}, o.unavailable("refresh token preparation failed")
	}
	// 提交用 PX 写 TTL，单位是毫秒：0 < remaining < 1ms 会被截断成 PX 0，
	// Redis 直接拒绝并让本次轮换变成 503。不足一个毫秒的剩余寿命与已过期
	// 在语义上无法区分（记录写入即过期），因此按「不存在/已过期」拒绝，
	// 而不是把一次正常的临期轮换报成服务不可用。
	remaining := time.Until(rec.ExpiresAt)
	if remaining < time.Millisecond {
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
	// 契约：refresh family 采用绝对生命周期，轮换不延长过期时间。
	// 这是有意的会话上限（与撤销 marker 的 TTL 对齐），不是遗漏的滑动续期；
	// 需要更长会话必须重新认证并开启新的 family。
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
