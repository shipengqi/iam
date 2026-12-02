package domain

import "strings"

// IsSelfOrDescendant answers whether path is node or lies under it in an
// Organization (组织) materialized path. This is the one authority for the
// ADR-0001 containment rule shared by policy enforcement and data scope.
// A missing node cannot prove containment: fail closed.
func IsSelfOrDescendant(path, node string) bool {
	if node == "" {
		return false
	}
	node = strings.TrimSuffix(node, "/")
	if path == node {
		return true
	}
	return strings.HasPrefix(path, node+"/")
}

// IsDescendant excludes the node itself.
func IsDescendant(path, node string) bool {
	return path != node && IsSelfOrDescendant(path, node)
}
