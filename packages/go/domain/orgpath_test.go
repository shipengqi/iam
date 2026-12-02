package domain

import "testing"

func TestOrganizationPathContainment(t *testing.T) {
	cases := []struct {
		name           string
		path, node     string
		selfOrDesc     bool
		descendantOnly bool
	}{
		{"self", "/root", "/root", true, false},
		{"child", "/root/child", "/root", true, true},
		{"grandchild", "/root/child/leaf", "/root", true, true},
		{"sibling prefix is not a child", "/root2/child", "/root", false, false},
		{"outside", "/other", "/root", false, false},
		{"trailing separator on node", "/root/child", "/root/", true, true},
		{"missing node fails closed", "/root/child", "", false, false},
		{"both empty fails closed", "", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsSelfOrDescendant(tc.path, tc.node); got != tc.selfOrDesc {
				t.Fatalf("IsSelfOrDescendant(%q,%q) = %v, want %v", tc.path, tc.node, got, tc.selfOrDesc)
			}
			if got := IsDescendant(tc.path, tc.node); got != tc.descendantOnly {
				t.Fatalf("IsDescendant(%q,%q) = %v, want %v", tc.path, tc.node, got, tc.descendantOnly)
			}
		})
	}
}
