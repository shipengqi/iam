package scim

import "github.com/iam-platform/iam/apps/admin-apiserver/internal/service"

// toServiceFilter 把 HTTP 查询 module 的过滤 AST 转成 service/repository 的
// 中性过滤结构；属性名与运算符已由 parseFilter 归一化。
func toServiceFilter(node *filterNode) *service.SCIMFilter {
	if node == nil {
		return nil
	}
	out := &service.SCIMFilter{
		Logic: node.logic,
		Attr:  node.attr,
		Op:    node.op,
		Value: node.value,
	}
	if node.left != nil {
		out.Left = toServiceFilter(node.left)
	}
	if node.right != nil {
		out.Right = toServiceFilter(node.right)
	}
	return out
}
