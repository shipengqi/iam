package rbac

import (
	"sort"
	"strings"
)

// RoleNode is the authoritative description of one role for inheritance.
// Codes are the graph's public identity; IDs resolve ParentID edges.
type RoleNode struct {
	ID, Code, ParentID, ScopeType, OrgID string
}

// Compatible reports whether a child role may inherit a parent role under
// ADR-0003's single rule: equal scope types and no narrower organization
// scope on the parent. Unknown or identical roles are incompatible.
func Compatible(child, parent RoleNode) bool {
	if child.Code == "" || parent.Code == "" || child.Code == parent.Code {
		return false
	}
	if child.ScopeType != parent.ScopeType {
		return false
	}
	return parent.OrgID == "" || parent.OrgID == child.OrgID
}

// RoleHierarchy is a validated child-to-parent graph. Declared edges are
// retained but only compatible ones are traversable, so an enforcer cannot
// inherit an edge the write side would have refused.
type RoleHierarchy struct {
	byCode map[string]RoleNode
	parent map[string]string // child code -> declared parent code
}

// NewRoleHierarchy builds the graph from the current role rows. Duplicate
// codes and missing parent rows are resolved deterministically; no traversal
// may loop forever on dirty data.
func NewRoleHierarchy(nodes []RoleNode) *RoleHierarchy {
	h := &RoleHierarchy{byCode: make(map[string]RoleNode, len(nodes)), parent: make(map[string]string, len(nodes))}
	byID := make(map[string]RoleNode, len(nodes))
	for _, n := range nodes {
		if _, exists := byID[n.ID]; n.ID != "" && !exists {
			byID[n.ID] = n
		}
		if _, exists := h.byCode[n.Code]; n.Code != "" && !exists {
			h.byCode[n.Code] = n
		}
	}
	for _, n := range nodes {
		if n.Code == "" || n.ParentID == "" {
			continue
		}
		parent, ok := byID[n.ParentID]
		if !ok || parent.Code == "" {
			continue
		}
		h.parent[n.Code] = parent.Code
	}
	return h
}

// Ancestors returns compatible ancestors of code, nearest first. The starting
// role is never included; a cycle or an incompatible edge stops the walk.
func (h *RoleHierarchy) Ancestors(code string) []string {
	if h == nil || code == "" {
		return nil
	}
	out := []string{}
	seen := map[string]bool{code: true}
	child := code
	for parent := h.parent[child]; parent != "" && !seen[parent]; parent = h.parent[child] {
		seen[parent] = true
		if !Compatible(h.byCode[child], h.byCode[parent]) {
			break
		}
		out = append(out, parent)
		child = parent
	}
	return out
}

// Node returns the role node behind a code.
func (h *RoleHierarchy) Node(code string) (RoleNode, bool) {
	if h == nil {
		return RoleNode{}, false
	}
	node, ok := h.byCode[code]
	return node, ok
}

// Roles returns every code that declares a parent, sorted for determinism.
func (h *RoleHierarchy) Roles() []string {
	if h == nil {
		return nil
	}
	out := make([]string, 0, len(h.parent))
	for code := range h.parent {
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

// DetectCycle returns one canonical description of a declared cycle, or ""
// when the graph is acyclic. Input order cannot change the result.
func (h *RoleHierarchy) DetectCycle() string {
	if h == nil {
		return ""
	}
	starts := h.Roles()
	for _, start := range starts {
		seen := map[string]int{}
		path := []string{}
		for current := start; current != ""; {
			if at, ok := seen[current]; ok {
				// Rotate to the smallest code so equivalent walks report the
				// same cycle regardless of the starting node.
				cycle := path[at:]
				min := 0
				for i, code := range cycle {
					if code < cycle[min] {
						min = i
					}
				}
				rotated := append(append([]string(nil), cycle[min:]...), cycle[:min]...)
				return strings.Join(rotated, " -> ") + " -> " + rotated[0]
			}
			seen[current] = len(path)
			path = append(path, current)
			current = h.parent[current]
		}
	}
	return ""
}
