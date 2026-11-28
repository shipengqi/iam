package webauthn

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

// ConfigFromIssuer 由 AUTH_ISSUER 推导 Relying Party 配置，并允许 WEBAUTHN_* 环境变量覆盖。
// 生产跨域名部署必须显式配置 RPOrigins，否则浏览器会拒绝凭据。
func ConfigFromIssuer(issuer string) (Config, error) {
	u, err := url.Parse(strings.TrimSpace(issuer))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return Config{}, fmt.Errorf("webauthn: invalid issuer %q", issuer)
	}
	rpID := strings.TrimSpace(os.Getenv("WEBAUTHN_RP_ID"))
	if rpID == "" {
		rpID = u.Hostname()
	}
	origins := strings.TrimSpace(os.Getenv("WEBAUTHN_RP_ORIGINS"))
	var list []string
	if origins == "" {
		list = []string{u.Scheme + "://" + u.Host}
	} else {
		for _, origin := range strings.Split(origins, ",") {
			if origin = strings.TrimSpace(origin); origin != "" {
				list = append(list, origin)
			}
		}
	}
	display := strings.TrimSpace(os.Getenv("WEBAUTHN_RP_DISPLAY_NAME"))
	if display == "" {
		display = "IAM"
	}
	return Config{RPID: rpID, RPDisplayName: display, RPOrigins: list}, nil
}
