package auth

import (
	"strings"

	"github.com/gin-gonic/gin"
)

// requestOrgID 先取路径中的真实目标，再取范围选择头。
// 头不能覆盖路径身份；仓储仍按权威数据范围复核。
func requestOrgID(c *gin.Context) string {
	if orgID := strings.TrimSpace(c.Param("org_id")); orgID != "" {
		return orgID
	}
	if strings.HasPrefix(c.FullPath(), "/api/v1/orgs/") {
		if orgID := strings.TrimSpace(c.Param("id")); orgID != "" {
			return orgID
		}
	}
	return strings.TrimSpace(c.GetHeader("X-Org-ID"))
}

// requestAttributes 直接构造 gRPC 使用的属性，避免中间嵌套 map 与再次打平。
// resource.* 来自服务端路由目标；客户端声明只能进入 request.* 或 headers.*。
func requestAttributes(c *gin.Context) map[string]string {
	ownerID := ""
	if strings.HasPrefix(c.FullPath(), "/api/v1/users/:id") {
		ownerID = strings.TrimSpace(c.Param("id"))
	}
	attrs := make(map[string]string, len(c.Request.Header)+5)
	attrs["request.path"] = c.Request.URL.Path
	attrs["request.method"] = strings.ToLower(c.Request.Method)
	attrs["env.remote_ip"] = c.ClientIP()
	attrs["resource.owner_id"] = ownerID
	attrs["request.owner_claim"] = strings.TrimSpace(c.GetHeader("X-Resource-Owner"))
	for key, values := range c.Request.Header {
		if len(values) > 0 {
			name := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
			attrs["headers."+name] = values[0]
		}
	}
	return attrs
}
