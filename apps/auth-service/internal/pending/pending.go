// Package pending 把「认证未完成 → 受限事务」的映射收进一个 seam。
//
// 账密、Passkey、MFA 三个入口只提供本次真实认证上下文与判定结果；
// state→purpose/code/message/factors/envelope 的映射只在这里发生一次。
// 本模块绝不签发 access token、refresh token 或登录会话：它只通过注入的
// mfachallenge.Store 建立受限事务，并返回一个 401 的 APIError 供端点直接写出。
package pending

import (
	"context"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Begin 建立受限事务并返回可直接交给 response.Fail 的错误。
//
// decision.State == StateCompleted 是调用方错误：这里以 fail-closed 的 500
// 拒绝，绝不吞掉判定、也不签发任何完整凭据。
func Begin(ctx context.Context, challenges mfachallenge.Store, subject authn.Context,
	binding *authtxn.Binding, decision authn.Decision) error {
	spec, ok := mapping[decision.State]
	if !ok || challenges == nil {
		return response.NewAPIError(response.CodeInternal,
			"pending login requires an incomplete decision and a challenge store", nil)
	}
	token, err := challenges.IssueTransaction(ctx, mfachallenge.Challenge{
		TenantID:          subject.TenantID,
		UserID:            subject.UserID,
		CredentialVersion: subject.CredentialVersion,
		Purpose:           spec.purpose,
		Methods:           subject.Methods,
		AuthTime:          subject.AuthTime,
		UserVerified:      subject.UserVerified,
		Binding:           binding,
	})
	if err != nil {
		return err
	}
	return response.NewAPIError(spec.code, spec.message, map[string]any{
		"mfa_token":         token,
		"expires_in":        mfachallenge.ExpiresInSeconds,
		"purpose":           spec.purpose,
		"available_factors": spec.factors(decision),
	})
}

type spec struct {
	purpose string
	code    string
	message string
	factors func(authn.Decision) []string
}

// 受限绑定/恢复可选择的因子是固定的两类认证器；还差因子时只列本次
// 真实可用且尚未验证的因子（来自统一判定），不凭绑定标记猜测。
func bindableFactors(authn.Decision) []string {
	return []string{authn.FactorTOTP, authn.FactorWebAuthn}
}

func availableFactors(d authn.Decision) []string {
	return append([]string(nil), d.Available...)
}

var mapping = map[authn.State]spec{
	authn.StateNeedsFactor: {
		purpose: mfachallenge.PurposeLogin,
		code:    response.CodeNeedsMFA,
		message: "MFA verification required",
		factors: availableFactors,
	},
	authn.StateNeedsEnrollment: {
		purpose: mfachallenge.PurposeEnroll,
		code:    response.CodeMFAEnrollmentRequired,
		message: "multi-factor authentication must be bound before this account can sign in",
		factors: bindableFactors,
	},
	authn.StateNeedsRecovery: {
		purpose: mfachallenge.PurposeEnroll,
		code:    response.CodeMFARecoveryRequired,
		message: "recovery code accepted; rebind an authenticator to finish signing in",
		factors: bindableFactors,
	},
}
