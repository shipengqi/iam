package service_test

import (
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestParsePagination(t *testing.T) {
	cases := []struct {
		name       string
		offset     string
		limit      string
		def, max   int
		wantOffset int
		wantLimit  int
		wantErr    bool
	}{
		{name: "defaults", def: 20, max: 200, wantLimit: 20},
		{name: "tenant defaults", def: 20, max: 100, wantLimit: 20},
		{name: "explicit values", offset: "40", limit: "10", def: 20, max: 200, wantOffset: 40, wantLimit: 10},
		{name: "limit at max", offset: "0", limit: "200", def: 20, max: 200, wantLimit: 200},
		{name: "tenant limit at max", limit: "100", def: 20, max: 100, wantLimit: 100},
		{name: "offset only", offset: "7", def: 50, max: 200, wantOffset: 7, wantLimit: 50},
		{name: "non-numeric offset", offset: "abc", def: 20, max: 200, wantErr: true},
		{name: "non-numeric limit", limit: "ten", def: 20, max: 200, wantErr: true},
		{name: "negative offset", offset: "-1", def: 20, max: 200, wantErr: true},
		{name: "zero limit", limit: "0", def: 20, max: 200, wantErr: true},
		{name: "negative limit", limit: "-5", def: 20, max: 200, wantErr: true},
		{name: "limit over max", limit: "201", def: 20, max: 200, wantErr: true},
		{name: "tenant limit over max", limit: "101", def: 20, max: 100, wantErr: true},
		{name: "abac over max", limit: "201", def: 50, max: 200, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			page, err := service.ParsePagination(tc.offset, tc.limit, tc.def, tc.max)
			if tc.wantErr {
				var apiErr *response.APIError
				if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation || apiErr.HTTPStatus != 400 {
					t.Fatalf("want explicit 400 validation error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if page.Offset != tc.wantOffset || page.Limit != tc.wantLimit {
				t.Fatalf("page = %+v, want offset=%d limit=%d", page, tc.wantOffset, tc.wantLimit)
			}
		})
	}
}

func TestNormalizePaginationRejectsInvalid(t *testing.T) {
	if _, err := service.NormalizePagination(0, 200, 200); err != nil {
		t.Fatalf("boundary limit should pass: %v", err)
	}
	if _, err := service.NormalizePagination(0, 0, 200); err == nil {
		t.Fatal("limit 0 must be rejected")
	}
}
