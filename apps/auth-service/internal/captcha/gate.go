package captcha

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Input 是调用方提交的验证码答案。它不含 kind：校验种类只来自签发时
// 固化在挑战记录里的值，请求体自带的字段仅作答案传输，不参与决策。
// Point 是点选验证码的一次点击坐标；Points 按用户点击顺序排列。
type Point struct {
	X int
	Y int
}

type Input struct {
	ID     string
	Text   string
	X      int
	Y      int
	Points []Point // click 多点有序答案；为空时回落单坐标 X/Y
	Angle  int     // rotate 答案：顺时针 0-359 度
}

// issuePolicy 是每次 Issue/Check 从权威配置读取出的内部策略快照。
// 成员全部来自 adm.Config()，请求体永不参与。
type issuePolicy struct {
	behavior        BehaviorType
	ttl             time.Duration
	image           imageDifficulty
	imageEnabled    bool
	behaviorEnabled bool
}

// enabled 报告该种类在本次策略快照下是否可用。
func (p issuePolicy) enabled(k Kind) bool {
	switch k {
	case KindImage:
		// 两种验证码都关闭时，高风险入口仍必须过一道人机校验（fail-closed），
		// 此时图像挑战是唯一可用的兜底；登录类入口由 Policy 判定为不需要。
		return p.imageEnabled || !p.behaviorEnabled
	case KindBehavior:
		return p.behaviorEnabled
	}
	return false
}

// kindMismatch 判定「挑战记录有效、属于本请求租户，但种类不在本次策略要求内」。
// 这是 Require 唯一需要让客户端切换挑战种类的失败原因：记录缺失/过期/重放/
// 跨租户仍按无效处理，不向客户端透露记录是否存在。
func (p issuePolicy) kindMismatch(scope Scope, tenantID string, want []Kind) bool {
	if scope.Kind == "" || scope.TenantID != tenantID || len(want) == 0 {
		return false
	}
	return !wantContains(want, scope.Kind)
}

// errKindMismatch 是 Check/Require 共用的内部哨兵：挑战本身有效，但种类不是
// 本次策略要求的。Check 仍映射为 CAPTCHA_INVALID（种类绑定不可降级）；
// Require 映射为 CAPTCHA_REQUIRED(kinds)，告知客户端切换挑战种类而不是
// 把「种类不对」误报成答案错误（例如图像验证码常驻时风险命中要求行为验证码）。
var errKindMismatch = errors.New("captcha: challenge kind does not satisfy policy")

// accepts 判定一张已签发的挑战能否用于本次校验，四项缺一不可：
// 签发租户等于本次请求租户、种类仍启用、种类命中策略要求、行为子类型与
// 当前策略一致。任何一项不符都是 CAPTCHA_INVALID——不降级、也不按目标租户的
// 当前配置把旧挑战「改判」成别的子类型。
func (p issuePolicy) accepts(scope Scope, tenantID string, want []Kind) bool {
	if scope.Kind == "" || scope.TenantID != tenantID {
		return false
	}
	if !p.enabled(scope.Kind) || !wantContains(want, scope.Kind) {
		return false
	}
	if scope.Kind == KindBehavior {
		return scope.Behavior == p.behavior
	}
	return scope.Behavior == ""
}

// Gate 是验证码的唯一 module：两个操作——为已准入租户签发指定种类的挑战、
// 按挑战记录固化的绑定校验并消费答案。调用方交出 *Admission 与受信任的 kind，
// 不交答案格式；三种行为实现都是 module 内部 adapter。
type Gate struct {
	store  Store
	image  *imageIssuer
	click  *clickIssuer
	slide  *slideIssuer
	rotate *rotateIssuer
}

// NewGate 构造 module。store 与各 issuer 共享同一个存储 adapter。
func NewGate(store Store) *Gate {
	if store == nil {
		return &Gate{}
	}
	return &Gate{
		store:  store,
		image:  newImageIssuer(store),
		click:  newClickIssuer(store),
		slide:  newSlideIssuer(store),
		rotate: newRotateIssuer(store),
	}
}

// Issue 为已准入租户签发挑战。kind 来自服务端策略；租户未启用该种类时拒绝。
// 签发时把租户与行为子类型一起固化进记录，校验期只做比对。
func (g *Gate) Issue(ctx context.Context, adm *tenantadmission.Admission, kind Kind) (*Challenge, error) {
	p, err := g.policyFrom(adm)
	if err != nil {
		return nil, err
	}
	if !p.enabled(kind) {
		return nil, kindDisabled(kind)
	}
	tenant := tenantOf(ctx)
	switch kind {
	case KindImage:
		return g.image.issue(ctx, p, tenant)
	case KindBehavior:
		switch p.behavior {
		case BehaviorSlide:
			return g.slide.issue(ctx, p, tenant)
		case BehaviorRotate:
			return g.rotate.issue(ctx, p, tenant)
		default:
			return g.click.issue(ctx, p, tenant)
		}
	}
	return nil, kindDisabled(kind)
}

// Require 执行一次「策略要求挑战」：没有要求则放行；有要求但未携带答案
// 返回 CAPTCHA_REQUIRED；携带答案但挑战种类不是本次策略要求的（例如风险
// 命中要求行为验证码、客户端仍提交图像挑战），挑战被消费并返回
// CAPTCHA_REQUIRED(kinds)，让客户端切换到正确种类重试而不是把种类不符误报
// 成答案错误；其余情况按策略 kinds 校验（含种类绑定与单次消费）。
// 登录、注册、找回等入口共用它，避免各自把「缺答案 / 答错 / 换种类」拆开实现
// 而与 Check 的绑定语义脱节。
func (g *Gate) Require(ctx context.Context, adm *tenantadmission.Admission, kinds []Kind, in Input) error {
	if len(kinds) == 0 {
		return nil
	}
	if strings.TrimSpace(in.ID) == "" {
		return RequiredError(kinds)
	}
	err := g.check(ctx, adm, kinds, in)
	if errors.Is(err, errKindMismatch) {
		return RequiredError(kinds)
	}
	return err
}

// Check 按挑战记录固化的绑定校验并消费答案。
// want 是调用方策略要求的种类（来自 Required）；非空时记录 kind 必须命中
// want，否则 CAPTCHA_INVALID——禁止用低成本种类满足高要求入口。want 为空
// 只用于独立的 /captcha/verify 调试端点，它不授予登录，仅受启用状态约束。
// 记录必须属于本次请求的租户，且行为子类型与签发时一致（按记录分派，
// 不按当前配置改判）。缺失/错误/过期/重放/跨租户/跨子类型/种类在 TTL 内被关闭
// 都是 CAPTCHA_INVALID；存储故障或未装配 module 是 503。
func (g *Gate) Check(ctx context.Context, adm *tenantadmission.Admission, want []Kind, in Input) error {
	err := g.check(ctx, adm, want, in)
	if errors.Is(err, errKindMismatch) {
		return invalidCaptcha()
	}
	return err
}

// check 是 Check 与 Require 共用的校验实现。唯一区别：记录种类不在 want 内时
// 返回 errKindMismatch 哨兵，由调用方决定对外语义。
func (g *Gate) check(ctx context.Context, adm *tenantadmission.Admission, want []Kind, in Input) error {
	p, err := g.policyFrom(adm)
	if err != nil {
		return err
	}
	in.ID = strings.TrimSpace(in.ID)
	if in.ID == "" {
		return invalidCaptcha()
	}
	scope, raw, err := g.store.Take(ctx, in.ID)
	if err != nil {
		return storeError(err)
	}
	if p.kindMismatch(scope, tenantOf(ctx), want) {
		return errKindMismatch
	}
	if !p.accepts(scope, tenantOf(ctx), want) {
		return invalidCaptcha()
	}
	switch scope.Kind {
	case KindImage:
		if !strings.EqualFold(raw, in.Text) {
			return invalidCaptcha()
		}
		return nil
	case KindBehavior:
		var ok bool
		switch scope.Behavior {
		case BehaviorSlide:
			ok, err = verifySlide(raw, in)
		case BehaviorRotate:
			ok, err = verifyRotate(raw, in)
		default:
			ok, err = verifyClick(raw, in)
		}
		if err != nil || !ok {
			return invalidCaptcha()
		}
		return nil
	}
	return invalidCaptcha()
}

// policyFrom 是启用状态、行为子类型、TTL 与难度的唯一读取点。adm 为 nil 属
// 装配/调用错误，fail-closed 返回 503，绝不猜测默认配置。
func (g *Gate) policyFrom(adm *tenantadmission.Admission) (issuePolicy, error) {
	if g == nil || g.store == nil || g.image == nil || g.click == nil || g.slide == nil || g.rotate == nil || adm == nil {
		return issuePolicy{}, captchaUnavailable("gate not configured")
	}
	auth := adm.Config().Auth
	ttl := time.Duration(auth.CaptchaTTLSeconds) * time.Second
	// 防御性 clamp：配置写入时已校验 60-600，这里再收一次，
	// 防止旧数据/手工改库让挑战长期有效。
	if ttl < 60*time.Second || ttl > 600*time.Second {
		ttl = DefaultTTL
	}
	return issuePolicy{
		behavior:        ParseBehaviorType(auth.CaptchaBehaviorType),
		ttl:             ttl,
		image:           imageDifficultyFor(auth.CaptchaImageDifficulty),
		imageEnabled:    auth.CaptchaImageEnabled,
		behaviorEnabled: auth.CaptchaBehaviorEnabled,
	}, nil
}

// wantContains 判定记录的 kind 是否命中策略要求。空 want 是独立校验端点的
// 显式语义：不绑定种类，仍受 p.enabled 约束。
func wantContains(want []Kind, kind Kind) bool {
	if len(want) == 0 {
		return true
	}
	for _, k := range want {
		if k == kind {
			return true
		}
	}
	return false
}

// tenantOf 读取本次请求的租户事实（httpsurface 中间件是唯一注入点）。
// 签发与校验都用它，因此绑定比较是「同一条通道的前后一致」，不需要第二个来源。
// 无租户上下文（测试、内部调用）两侧都为空，不构成跨租户；只要任一侧带租户，
// 两侧就必须严格相等。
func tenantOf(ctx context.Context) string {
	tid, _ := domain.TenantIDFromContext(ctx)
	return tid
}

func invalidCaptcha() error {
	return response.NewAPIError(response.CodeCaptchaInvalid, "invalid or expired captcha", nil)
}

func kindDisabled(kind Kind) error {
	return response.NewAPIError(response.CodeCaptchaKindDisabled, "captcha kind is not enabled",
		map[string]any{"kind": string(kind)})
}
