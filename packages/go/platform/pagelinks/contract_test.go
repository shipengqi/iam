package pagelinks_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/pagelinks"
)

type caseFile struct {
	Bases []struct {
		Name string `json:"name"`
		Base string `json:"base"`
		OK   bool   `json:"ok"`
		Code string `json:"code"`
	} `json:"bases"`
	Links []struct {
		Name   string `json:"name"`
		Base   string `json:"base"`
		Path   string `json:"path"`
		Tenant string `json:"tenant"`
		Token  string `json:"token"`
		Want   string `json:"want"`
	} `json:"links"`
	InvalidTenant []struct {
		Name   string `json:"name"`
		Base   string `json:"base"`
		Path   string `json:"path"`
		Tenant string `json:"tenant"`
		Token  string `json:"token"`
		Code   string `json:"code"`
	} `json:"invalidTenant"`
}

func loadCases(t *testing.T) caseFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases caseFile
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func errorCode(err error) string {
	if err == nil {
		return ""
	}
	if api, ok := err.(*pagelinks.Error); ok {
		return string(api.Code)
	}
	return err.Error()
}

func TestSharedBaseCases(t *testing.T) {
	for _, tc := range loadCases(t).Bases {
		t.Run(tc.Name, func(t *testing.T) {
			err := pagelinks.ValidateBase(tc.Base)
			if tc.OK {
				if err != nil {
					t.Fatalf("ValidateBase(%q) = %v, want valid", tc.Base, err)
				}
				return
			}
			if got := errorCode(err); got != tc.Code {
				t.Fatalf("ValidateBase(%q) = %q, want %q", tc.Base, got, tc.Code)
			}
		})
	}
}

func TestSharedLinkCases(t *testing.T) {
	for _, tc := range loadCases(t).Links {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := pagelinks.Resolve(tc.Base, tc.Path, tc.Tenant, tc.Token)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if got != tc.Want {
				t.Fatalf("Resolve = %q, want %q", got, tc.Want)
			}
			if strings.Contains(got, "api_base") || strings.Contains(got, "issuer") {
				t.Fatalf("link leaked auth parameters: %s", got)
			}
		})
	}
}

func TestSharedInvalidTenantCases(t *testing.T) {
	for _, tc := range loadCases(t).InvalidTenant {
		t.Run(tc.Name, func(t *testing.T) {
			_, err := pagelinks.Resolve(tc.Base, tc.Path, tc.Tenant, tc.Token)
			if got := errorCode(err); got != tc.Code {
				t.Fatalf("Resolve = %q, want %q", got, tc.Code)
			}
		})
	}
}
