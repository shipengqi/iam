package handler

import (
	"net/http"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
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
