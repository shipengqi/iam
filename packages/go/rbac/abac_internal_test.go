package rbac

import "testing"

func TestCompareInAndContainsAcceptStringSlice(t *testing.T) {
	ok, err := compare("b", []string{"a", "b"}, "in")
	if err != nil || !ok {
		t.Fatalf("in []string = %v, %v; want true", ok, err)
	}
	ok, err = compare("c", []string{"a", "b"}, "not_in")
	if err != nil || !ok {
		t.Fatalf("not_in []string = %v, %v; want true", ok, err)
	}
	ok, err = compare([]string{"admin", "ops"}, "admin", "contains")
	if err != nil || !ok {
		t.Fatalf("contains []string = %v, %v; want true", ok, err)
	}
	ok, err = compare([]string{}, "admin", "contains")
	if err != nil || ok {
		t.Fatalf("contains empty []string = %v, %v; want false", ok, err)
	}
}

func TestIsEmptyAcceptsStringSlice(t *testing.T) {
	if !isEmpty([]string{}) {
		t.Fatal("empty []string must be empty")
	}
	if isEmpty([]string{"x"}) {
		t.Fatal("non-empty []string must not be empty")
	}
}

func TestValidateConditionAcceptsStringSliceIn(t *testing.T) {
	if err := ValidateCondition(map[string]any{
		"attr": "user.team", "op": "in", "value": []string{"a", "b"},
	}); err != nil {
		t.Fatalf("ValidateCondition([]string) = %v", err)
	}
}
