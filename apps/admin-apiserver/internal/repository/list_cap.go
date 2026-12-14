package repository

// ListCap 是非分页管理列表的 SQL 硬上限。这些接口不暴露分页参数，
// 但也不能把整张表读进内存：上限只是失控增长的边界，
// 正常租户的配置规模（应用、IdP、Webhook、SCIM Token、组授权）远低于它。
const ListCap = 1000

// boundedLimit 把调用方声明的 limit 收敛到 [1, ListCap]。
// GORM 的 Limit(-1) 等于取消 LIMIT，所以分页读必须在这里再守一道，
// 不能只依赖 handler 的校验，否则服务层一次 limit=-1 就是全表扫描。
func boundedLimit(limit int) int {
	if limit <= 0 || limit > ListCap {
		return ListCap
	}
	return limit
}
