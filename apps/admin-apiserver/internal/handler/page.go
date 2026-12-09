package handler

import (
	"net/http"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// parsePage 是管理面唯一的分页解析入口：默认值与上限由调用方声明，
// 非法参数显式返回 400（CodeValidation），不再静默回退默认值。
func parsePage(req *http.Request, def, max int) (int, int, error) {
	page, err := service.ParsePagination(req.URL.Query().Get("offset"), req.URL.Query().Get("limit"), def, max)
	if err != nil {
		return 0, 0, err
	}
	return page.Offset, page.Limit, nil
}

// parseSearch 是所有管理面列表共用的关键词解析入口：统一裁剪空白与长度，
// 避免每个 handler 自行解释 q，也防止超长查询直接下推到仓储。
func parseSearch(req *http.Request) (string, error) {
	q := strings.TrimSpace(req.URL.Query().Get("q"))
	if len(q) > 128 {
		return "", response.NewAPIError(response.CodeValidation, "invalid search query", map[string]string{
			"q": "must be at most 128 characters",
		})
	}
	return q, nil
}
