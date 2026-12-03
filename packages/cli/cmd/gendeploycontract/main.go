// Command gendeploycontract renders the deployment adapters owned by
// packages/go/platform/deploycontract. With --check it verifies that every
// generated block is current without writing anything.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/iam-platform/iam/packages/go/platform/deploycontract"
)

type edit struct {
	path string
	fn   func(content string) (string, error)
}

func main() {
	check := flag.Bool("check", false, "verify generated blocks without writing")
	flag.Parse()
	root, err := deploycontract.RepoRoot()
	if err != nil {
		fail(err)
	}
	registrations, err := deploycontract.RenderRegistrations()
	if err != nil {
		fail(err)
	}
	consoleJSON, err := deploycontract.RenderClientJSON("console")
	if err != nil {
		fail(err)
	}
	pagesJSON, err := deploycontract.RenderClientJSON("pages")
	if err != nil {
		fail(err)
	}

	block := func(begin, end, body string) func(string) (string, error) {
		return func(content string) (string, error) {
			return deploycontract.ReplaceBlock(content, begin, end, body)
		}
	}
	full := func(body string) func(string) (string, error) {
		return func(string) (string, error) { return body, nil }
	}

	edits := []edit{
		{"deploy/ecs/deploy.sh", block(deploycontract.BeginMarker+" runtime.env", deploycontract.EndNamed("runtime.env"), deploycontract.RenderEnv(deploycontract.TargetECSRuntime, ""))},
		{"deploy/ecs/deploy.sh", block(deploycontract.BeginMarker+" frontend.env", deploycontract.EndNamed("frontend.env"), deploycontract.RenderEnv(deploycontract.TargetECSFrontend, ""))},
		{"deploy/ecs/deploy.sh", block(deploycontract.SQLBeginMarker+" registration", deploycontract.SQLEndNamed("registration"), registrations)},
		{"deploy/ecs/deploy.sh", block(deploycontract.BeginMarker+" blacklist", deploycontract.EndNamed("blacklist"), deploycontract.RenderECSBlacklist())},
		{"deploy/helm/iam/templates/configmap.yaml", block(deploycontract.BeginMarker, deploycontract.EndMarker, deploycontract.RenderConfigMapYAML())},
		{"deploy/helm/iam/values.yaml", block(deploycontract.BeginMarker, deploycontract.EndMarker, deploycontract.RenderHelmValues())},
		{"configs/private.env.example", block(deploycontract.BeginMarker, deploycontract.EndMarker, deploycontract.RenderEnv(deploycontract.TargetEnvPrivate, "private"))},
		{"configs/saas.env.example", block(deploycontract.BeginMarker, deploycontract.EndMarker, deploycontract.RenderEnv(deploycontract.TargetEnvSaaS, "saas"))},
		{"deploy/docker/config-console.json.template", full(consoleJSON)},
		{"deploy/docker/config-pages.json.template", full(pagesJSON)},
		{"apps/console-web/src/runtime-config.ts", block(deploycontract.TSBegin, deploycontract.TSEnd, bodyOf(deploycontract.RenderFrontendRuntimeTS(), deploycontract.TSBegin, deploycontract.TSEnd))},
		{"apps/pages-web/src/runtime-config.ts", block(deploycontract.TSBegin, deploycontract.TSEnd, bodyOf(deploycontract.RenderFrontendRuntimeTS(), deploycontract.TSBegin, deploycontract.TSEnd))},
	}

	failed := false
	for _, e := range edits {
		path := filepath.Join(root, filepath.FromSlash(e.path))
		data, err := os.ReadFile(path)
		if err != nil {
			fail(err)
		}
		next, err := e.fn(string(data))
		if err != nil {
			fail(err)
		}
		if *check {
			if next != string(data) {
				fmt.Fprintf(os.Stderr, "stale: %s\n", e.path)
				failed = true
			}
			continue
		}
		if next != string(data) {
			if err := os.WriteFile(path, []byte(next), 0644); err != nil {
				fail(err)
			}
			fmt.Println("generated", e.path)
		}
	}
	if failed {
		os.Exit(1)
	}
	if violations := deploycontract.ValidateArtifacts(root); len(violations) > 0 {
		for _, v := range violations {
			fmt.Fprintln(os.Stderr, v.String())
		}
		os.Exit(1)
	}
}

func bodyOf(block, begin, end string) string {
	body, ok := deploycontract.Block(block, begin, end)
	if !ok {
		panic("deploycontract: generated reader block missing")
	}
	return body
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
