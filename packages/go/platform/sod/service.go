// Package sod 拥有职责分离的规则：互斥角色对的规范化与冲突判定。
// 仓储只提供事实，写入侧与运行时都调用本模块，不各自解释角色对顺序。
package sod

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrSelfExclusion 表示把角色声明为与自身互斥。
var ErrSelfExclusion = errors.New("sod: role cannot exclude itself")

// Rule 是规范化后的互斥角色对，RoleA < RoleB。
type Rule struct {
	RoleA string
	RoleB string
}

// ConflictError 携带命中的互斥对，供 API 返回稳定错误细节。
type ConflictError struct {
	Rule Rule
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("mutually exclusive roles: %s and %s", e.Rule.RoleA, e.Rule.RoleB)
}

// Normalize 把无序角色对收敛为唯一表示；空值与自互斥均拒绝。
func Normalize(a, b string) (Rule, error) {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" || a == b {
		return Rule{}, ErrSelfExclusion
	}
	if a > b {
		a, b = b, a
	}
	return Rule{RoleA: a, RoleB: b}, nil
}

// FindConflict 判断新角色与既有角色集合是否命中任一互斥规则。
// 先按规范顺序比较，避免调用方记错角色对方向。
func FindConflict(newRole string, heldRoles []string, rules []Rule) (Rule, bool) {
	newRole = strings.TrimSpace(newRole)
	if newRole == "" {
		return Rule{}, false
	}
	held := map[string]bool{}
	for _, role := range heldRoles {
		held[strings.TrimSpace(role)] = true
	}
	for _, rule := range rules {
		if newRole == rule.RoleA && held[rule.RoleB] || newRole == rule.RoleB && held[rule.RoleA] {
			return rule, true
		}
	}
	return Rule{}, false
}

// FindPairConflict 判断两个角色集合之间是否存在互斥，用于新增一条规则前的自检。
func FindPairConflict(left, right []string, rules []Rule) (Rule, bool) {
	for _, role := range left {
		if rule, ok := FindConflict(role, right, rules); ok {
			return rule, true
		}
	}
	return Rule{}, false
}

// NormalizeRules 把存储层返回的规则统一到同一表示并去重。
func NormalizeRules(rules []Rule) []Rule {
	out := make([]Rule, 0, len(rules))
	seen := map[Rule]bool{}
	for _, rule := range rules {
		normalized, err := Normalize(rule.RoleA, rule.RoleB)
		if err != nil || seen[normalized] {
			continue
		}
		seen[normalized] = true
		out = append(out, normalized)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RoleA != out[j].RoleA {
			return out[i].RoleA < out[j].RoleA
		}
		return out[i].RoleB < out[j].RoleB
	})
	return out
}
