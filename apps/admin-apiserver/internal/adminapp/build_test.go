package adminapp

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/db"
)

func TestBuildRejectsMissingDependencies(t *testing.T) {
	if _, err := Build(Infra{}); err == nil {
		t.Fatal("Build accepted a missing store")
	}
	if _, err := Build(Infra{Store: &db.Store{}}); err == nil {
		t.Fatal("Build accepted a missing auth client")
	}
}
