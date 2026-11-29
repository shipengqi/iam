package lockout

import "strings"

// IdentifierKey 按用户输入的标识（手机号/邮箱/用户名）计数，仅在无法解析到
// 用户时使用——它能防止对不存在标识的洪水尝试，但不具备归并语义。
func IdentifierKey(tenantID, identifier string) string {
	return tenantID + ":id:" + strings.ToLower(strings.TrimSpace(identifier))
}

// UserKey 按 userID 计数。手机号/邮箱/用户名指向同一用户时共享这一把锁，
// 因此换标识重试不会绕过失败计数。两类 key 用不同前缀避免碰撞。
func UserKey(tenantID, userID string) string {
	return tenantID + ":u:" + userID
}
