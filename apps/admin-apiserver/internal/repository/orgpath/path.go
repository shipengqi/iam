// Package orgpath 处理组织树的物化路径（materialized path）。
// path 形如 /rootID/childID/leafID，以 ID 序列表示从根到当前节点的路径。
package orgpath

import "strings"

const separator = "/"

// RootPath 生成根组织路径。
func RootPath(id string) string { return separator + id }

// ChildPath 生成子节点路径：父路径 + "/" + 子节点 ID。
func ChildPath(parentPath, childID string) string {
	if parentPath == "" || parentPath == separator {
		return RootPath(childID)
	}
	return strings.TrimSuffix(parentPath, separator) + separator + childID
}

// Depth 返回节点深度（根为 0）。
func Depth(path string) int {
	n := strings.Count(path, separator)
	if strings.HasSuffix(path, separator) {
		n--
	}
	// /root 有 1 个分隔符但深度为 0
	if n <= 1 {
		return 0
	}
	return n - 1
}

// IsDescendantOf 判断 path 是否为 ancestorPath 的后代（不含自身）。
func IsDescendantOf(path, ancestorPath string) bool {
	if path == ancestorPath || ancestorPath == "" {
		return false
	}
	prefix := strings.TrimSuffix(ancestorPath, separator) + separator
	return strings.HasPrefix(path, prefix)
}

// IsSelfOrDescendant 判断 path 是否为自身或其后代。
func IsSelfOrDescendant(path, nodePath string) bool {
	return path == nodePath || IsDescendantOf(path, nodePath)
}

// ParentPath 返回直接父路径；根节点返回空串。
func ParentPath(path string) string {
	idx := strings.LastIndex(strings.TrimSuffix(path, separator), separator)
	if idx <= 0 {
		return ""
	}
	return path[:idx]
}

// Reparent 计算节点被移动到新父节点后的新路径前缀。
// 调用方据此用 SQL 批量更新：newPath = newPrefix + oldPath[len(oldPrefix):]。
func Reparent(oldPath, newParentPath, nodeID string) string {
	return ChildPath(newParentPath, nodeID)
}

// RewriteDescendantPath 将旧路径前缀替换为新前缀，用于移动节点时同步更新其所有后代。
// 例如 oldPrefix=/a/b, newPrefix=/x/b, path=/a/b/c → /x/b/c。
func RewriteDescendantPath(path, oldPrefix, newPrefix string) string {
	if path == oldPrefix {
		return newPrefix
	}
	if IsDescendantOf(path, oldPrefix) {
		return newPrefix + strings.TrimPrefix(path, oldPrefix)
	}
	return path
}

// LastID 返回路径末端的节点 ID。
func LastID(path string) string {
	trimmed := strings.TrimSuffix(path, separator)
	idx := strings.LastIndex(trimmed, separator)
	if idx < 0 {
		return trimmed
	}
	return trimmed[idx+1:]
}
