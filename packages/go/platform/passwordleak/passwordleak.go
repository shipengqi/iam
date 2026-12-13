// Package passwordleak 是泄露密码查询的唯一外部 adapter。
//
// domain 拥有策略判定和离线字典；本模块只实现 HIBP k-anonymity 查询：
// 仅发送 SHA-1 前 5 位，完整指纹留在本机比对。远端不可达、状态码异常或
// 超时一律返回 ErrUnavailable，由 domain 映射为可观察的校验失败，绝不
// 静默放行。离线模式是显式配置，不是网络失败后的隐式降级。
package passwordleak

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/configenv"
)

// 部署契约登记的环境变量。所有读取都经过 FromEnv，进程其他位置不得私读。
const (
	EnvMode        = "PASSWORD_LEAK_MODE"
	EnvAPIKey      = "HIBP_API_KEY"
	EnvBaseURL     = "HIBP_BASE_URL"
	EnvTimeoutMS   = "PASSWORD_LEAK_TIMEOUT_MS"
	DefaultBaseURL = "https://api.pwnedpasswords.com"
)

// ErrUnavailable 表示泄露库查询无法完成。调用方必须把它当作校验失败
// （503/state unavailable），不能当作「未泄露」。
var ErrUnavailable = errors.New("password leak source unavailable")

// rangePath 是 HIBP Pwned Passwords 的 k-anonymity 端点。该 API 只有
// `/range/{5-hex}`，没有版本前缀；拼上 `/v3` 会让每个请求都 404。
const rangePath = "/range/"

// maxDrainBytes 限制「命中后顺手读完 body 以复用连接」的读取量，
// 避免被异常大的响应拖住或耗尽内存。
const maxDrainBytes = 64 << 10

// maxBodyBytes 是单次 range 响应的读取上限。HIBP 的最大桶约 2MB，
// 留足余量；一旦读满上限说明响应被截断，必须报 ErrUnavailable，
// 否则会漏掉后面的命中行而静默判为「未泄露」。
const maxBodyBytes = 8 << 20

// countingReader 记录已读字节数，用于判断响应是否被上限截断。
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// ModeOffline 只查内置离线字典；ModeHIBP 先查离线字典，再查 HIBP。
const (
	ModeOffline = "offline"
	ModeHIBP    = "hibp"
)

// Checker 与 domain.PasswordLeakChecker 是同一 seam；这里重复声明是为了
// 让本包可以独立测试，不依赖调用方导入 domain 的接口名。
type Checker interface {
	Check(ctx context.Context, password string) (bool, error)
}

// Config 是构造 Checker 的完整配置。Mode 为空按离线模式处理。
type Config struct {
	Mode    string
	APIKey  string
	BaseURL string
	Timeout time.Duration
}

type checker struct {
	remote bool
	apiKey string
	base   *url.URL
	client *http.Client
}

// Offline 返回只使用 domain 内置字典的 checker。
func Offline() Checker { return &checker{} }

// New 一次性校验配置并构造 checker。HIBP 模式缺 API Key / 非法 Base URL /
// 非法超时都在构造期失败，而不是在用户注册时才暴露。
func New(cfg Config) (Checker, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	switch mode {
	case "", ModeOffline:
		return Offline(), nil
	case ModeHIBP:
		// 继续走下方构造。
	default:
		return nil, fmt.Errorf("passwordleak: unsupported mode %q", cfg.Mode)
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("passwordleak: HIBP mode requires an API key")
	}
	baseRaw := strings.TrimSpace(cfg.BaseURL)
	if baseRaw == "" {
		baseRaw = DefaultBaseURL
	}
	base, err := url.Parse(baseRaw)
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") ||
		base.RawQuery != "" || base.Fragment != "" || base.User != nil {
		return nil, fmt.Errorf("passwordleak: invalid HIBP base URL %q", cfg.BaseURL)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &checker{
		remote: true,
		apiKey: cfg.APIKey,
		base:   base,
		client: &http.Client{Timeout: timeout},
	}, nil
}

// FromEnv 是进程唯一的部署配置入口。离线模式不需要任何密钥；HIBP 模式
// 要求显式提供 API Key，网络失败后的行为由 Check 的 ErrUnavailable 定义。
func FromEnv() (Checker, error) {
	timeout, err := configenv.Duration(EnvTimeoutMS, 2*time.Second, time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("passwordleak: %w", err)
	}
	return New(Config{
		Mode:    os.Getenv(EnvMode),
		APIKey:  os.Getenv(EnvAPIKey),
		BaseURL: os.Getenv(EnvBaseURL),
		Timeout: timeout,
	})
}

// Check 先查离线字典；只有离线未命中且配置了 HIBP 时才发起网络查询。
func (c *checker) Check(ctx context.Context, password string) (bool, error) {
	if domain.OfflineLeaked(password) {
		return true, nil
	}
	if !c.remote {
		return false, nil
	}
	full := domain.SHA1Hex(password)
	reqURL := *c.base
	reqURL.Path = strings.TrimSuffix(reqURL.Path, "/") + rangePath + full[:5]
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL.String(), nil)
	if err != nil {
		return false, fmt.Errorf("%w: build request: %v", ErrUnavailable, err)
	}
	req.Header.Set("User-Agent", "iam-passwordleak/1.0")
	req.Header.Set("hibp-api-key", c.apiKey)
	resp, err := c.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		// 端点存在时不会返回 404；404 说明路径或基地址配错，绝不能
		// 当成「未泄露」放行，否则泄露检测整体静默失效。
		return false, fmt.Errorf("%w: status %d from %s (base %s)", ErrUnavailable, resp.StatusCode, reqURL.Path, c.base.Redacted())
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return false, fmt.Errorf("%w: status %d", ErrUnavailable, resp.StatusCode)
	}
	suffix := strings.ToUpper(full[5:])
	body := &countingReader{r: io.LimitReader(resp.Body, maxBodyBytes)}
	scanner := bufio.NewScanner(body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		got, _, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(got, suffix) {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
			return true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("%w: read response: %v", ErrUnavailable, err)
	}
	if body.n >= maxBodyBytes {
		return false, fmt.Errorf("%w: response exceeded %d bytes", ErrUnavailable, maxBodyBytes)
	}
	return false, nil
}
