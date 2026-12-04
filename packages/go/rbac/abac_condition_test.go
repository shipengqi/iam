package rbac_test

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/rbac"
)

func TestValidateConditionAcceptsEvaluatorShapes(t *testing.T) {
	valid := []map[string]any{
		{},
		{"attr": "user.department", "op": "eq", "value": "eng"},
		{"attr": "resource.owner_id", "op": "eq", "value": "${user.id}"},
		{"attr": "user.level", "op": "in", "value": []any{"1", "2"}},
		{"attr": "user.email", "op": "pr"},
		{"all": []any{
			map[string]any{"attr": "user.level", "op": "gte", "value": 3},
			map[string]any{"any": []any{
				map[string]any{"attr": "env.emergency", "op": "eq", "value": true},
				map[string]any{"not": map[string]any{"attr": "user.locked", "op": "eq", "value": true}},
			}},
		}},
	}
	for _, cond := range valid {
		if err := rbac.ValidateCondition(cond); err != nil {
			t.Fatalf("condition %v: %v", cond, err)
		}
	}
}

func TestValidateConditionRejectsErrorsBeforeEvaluation(t *testing.T) {
	invalid := []map[string]any{
		{"attr": "a", "op": "matches", "value": "x"},
		{"attr": "a"},
		{"attr": "a", "op": "eq"},
		{"attr": "a", "op": "in", "value": "x"},
		{"attr": "a", "op": "pr", "value": "x", "extra": true},
		{"all": []any{}},
		{"any": []any{"not-an-object"}},
		{"not": "not-an-object"},
		{"all": []any{map[string]any{"attr": "a", "op": "pr"}}, "any": []any{map[string]any{"attr": "b", "op": "pr"}}},
		{"all": []any{map[string]any{"attr": "a", "op": "pr"}}, "value": 1},
	}
	for _, cond := range invalid {
		err := rbac.ValidateCondition(cond)
		if err == nil || !strings.Contains(err.Error(), "ABAC") {
			t.Fatalf("condition %v: want validation error, got %v", cond, err)
		}
	}
}
