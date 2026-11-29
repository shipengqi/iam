package service

import (
	"strconv"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 分页阈值集中在此处，调用方只声明自己的默认值与上限。
const (
	PageDefault     = 20
	PageMax         = 200
	PageDefaultABAC = 50
	PageMaxTenant   = 100
	PageDefaultSCIM = 50
)

// Pagination 是跨 handler / SCIM 共用的偏移分页结果。
type Pagination struct {
	Offset int
	Limit  int
}

// ParsePagination 是唯一的分页参数解析器：空值取调用方默认值，
// 非法值（非整数、offset < 0、limit < 1、limit > max）显式返回 400，
// 不再静默回退到默认值。
func ParsePagination(rawOffset, rawLimit string, def, max int) (Pagination, error) {
	offset := 0
	if value := strings.TrimSpace(rawOffset); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return Pagination{}, invalidPagination("offset", "offset must be an integer")
		}
		offset = parsed
	}
	limit := def
	if value := strings.TrimSpace(rawLimit); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return Pagination{}, invalidPagination("limit", "limit must be an integer")
		}
		limit = parsed
	}
	return NormalizePagination(offset, limit, max)
}

// NormalizePagination 校验已解析的分页值，供服务层作为第二道防线复用同一规则。
func NormalizePagination(offset, limit, max int) (Pagination, error) {
	if offset < 0 {
		return Pagination{}, invalidPagination("offset", "offset must be >= 0")
	}
	if limit < 1 || limit > max {
		return Pagination{}, invalidPagination("limit", "limit must be between 1 and "+strconv.Itoa(max))
	}
	return Pagination{Offset: offset, Limit: limit}, nil
}

func invalidPagination(field, message string) *response.APIError {
	return response.NewAPIError(response.CodeValidation, "invalid pagination", map[string]string{
		field: message,
	})
}

// InvalidPagination 供自定义参数名（如 SCIM startIndex）复用同一错误形态。
func InvalidPagination(field, message string) error {
	return invalidPagination(field, message)
}
