package deploycontract_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/deploycontract"
)

// testOnlyKeys are read by Go code but deliberately absent from deployment
// artifacts (local/test harnesses). Every other env literal read by a process
// must be declared in the contract.
var testOnlyKeys = map[string]struct{}{
	"B1_DB_DSN":    {}, // dbtest fixture, DSN-free contract tests skip without it
	"B1_DB_DRIVER": {},
}

// scanGoEnvKeys walks the Go process sources. It returns all string literals
// shaped like env keys (so a C3 LoadConfig refactor that stores keys in a
// struct or map still counts as consumption) and the narrower set of literals
// actually passed to env readers.
func scanGoEnvKeys(t *testing.T, root string) (all, readers map[string]struct{}) {
	t.Helper()
	all, readers = map[string]struct{}{}, map[string]struct{}{}
	roots := []string{
		filepath.Join(root, "apps"),
		filepath.Join(root, "packages", "go", "platform"),
		filepath.Join(root, "packages", "cli"),
	}
	keyShape := regexp.MustCompile(`^[A-Z][A-Z0-9_]{2,}$`)
	readerName := regexp.MustCompile(`(?i)env`)

	for _, scanRoot := range roots {
		err := filepath.Walk(scanRoot, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			consts := map[string]string{}
			ast.Inspect(file, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.GenDecl:
					if v.Tok != token.CONST {
						return true
					}
					for _, spec := range v.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok || len(vs.Values) == 0 {
							continue
						}
						lit, ok := vs.Values[0].(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							continue
						}
						raw := strings.Trim(lit.Value, `"`+"`")
						if keyShape.MatchString(raw) {
							consts[vs.Names[0].Name] = raw
							all[raw] = struct{}{}
						}
					}
				case *ast.BasicLit:
					if v.Kind != token.STRING {
						return true
					}
					raw := strings.Trim(v.Value, `"`+"`")
					if keyShape.MatchString(raw) {
						all[raw] = struct{}{}
					}
				case *ast.CallExpr:
					name := ""
					switch fn := v.Fun.(type) {
					case *ast.Ident:
						name = fn.Name
					case *ast.SelectorExpr:
						name = fn.Sel.Name
					}
					if !readerName.MatchString(name) || len(v.Args) == 0 {
						return true
					}
					switch arg := v.Args[0].(type) {
					case *ast.BasicLit:
						if arg.Kind == token.STRING {
							raw := strings.Trim(arg.Value, `"`+"`")
							if keyShape.MatchString(raw) {
								readers[raw] = struct{}{}
							}
						}
					case *ast.Ident:
						if raw, ok := consts[arg.Name]; ok {
							readers[raw] = struct{}{}
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", scanRoot, err)
		}
	}
	return all, readers
}

func TestEnvKeyParity(t *testing.T) {
	root, err := deploycontract.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	all, readers := scanGoEnvKeys(t, root)
	declared := map[string]struct{}{}
	var goConsumed []string
	for _, k := range deploycontract.Keys() {
		declared[k.Name] = struct{}{}
		for _, c := range k.Consumers {
			switch c {
			case "auth", "admin", "worker", "bootstrap", "iamctl":
				goConsumed = append(goConsumed, k.Name)
			}
		}
	}
	for _, key := range goConsumed {
		if _, ok := all[key]; !ok {
			t.Errorf("deployment-injected/consumed key %q is not read anywhere in Go processes", key)
		}
	}
	for key := range readers {
		if _, ok := declared[key]; ok {
			continue
		}
		if _, ok := testOnlyKeys[key]; ok {
			continue
		}
		t.Errorf("Go process reads undeclared env key %q", key)
	}
}

func TestNoSilentEnvFallbackMarkers(t *testing.T) {
	// The contract never renders an `err == nil -> default` style fallback:
	// generated env lines are explicit assignments or empty values only.
	for _, target := range []deploycontract.Target{
		deploycontract.TargetECSRuntime, deploycontract.TargetECSFrontend,
		deploycontract.TargetEnvPrivate, deploycontract.TargetEnvSaaS,
	} {
		for _, line := range strings.Split(deploycontract.RenderEnv(target, "private"), "\n") {
			if strings.Contains(line, "||") || strings.Contains(line, ":-") {
				t.Errorf("target %s renders a silent fallback: %s", target, line)
			}
		}
	}
}

// Helm hook resources run before the release's own manifests are created, so a
// hook may only reference other hooks or cluster-provided defaults. Release-scoped
// helpers (iam.secretName / iam.serviceAccountName / iam.envFrom) resolve to
// objects that do not exist yet, which breaks fresh installs.
func TestHelmHookTemplatesUseHookScopedReferences(t *testing.T) {
	root, err := deploycontract.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "deploy", "helm", "iam", "templates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	releaseScoped := []string{
		`include "iam.secretName"`,
		`include "iam.serviceAccountName"`,
		`include "iam.envFrom"`,
	}
	hooks := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if !strings.Contains(text, "helm.sh/hook:") {
			continue
		}
		hooks++
		for _, ref := range releaseScoped {
			if strings.Contains(text, ref) {
				t.Errorf("deploy/helm/iam/templates/%s runs as a Helm hook but references release-scoped %s; use the hook-scoped helper instead", entry.Name(), ref)
			}
		}
	}
	if hooks == 0 {
		t.Fatal("no Helm hook templates found; the pre-install scoping guard inspected nothing")
	}
}

func TestArtifactKeySetParity(t *testing.T) {
	root, err := deploycontract.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range deploycontract.ValidateArtifacts(root) {
		t.Error(v.String())
	}
}

func TestRenderedBlocksAreCurrent(t *testing.T) {
	root, err := deploycontract.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	check := func(rel, begin, end, want string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		block, ok := deploycontract.Block(string(data), begin, end)
		if !ok {
			t.Fatalf("%s: missing generated block %q", rel, begin)
		}
		if strings.TrimSpace(block) != strings.TrimSpace(want) {
			t.Errorf("%s: generated block drifted from manifest\nwant:\n%s\ngot:\n%s", rel, want, block)
		}
	}
	check("deploy/ecs/deploy.sh", deploycontract.BeginMarker+" runtime.env", deploycontract.EndMarker, deploycontract.RenderEnv(deploycontract.TargetECSRuntime, ""))
	check("deploy/ecs/deploy.sh", deploycontract.BeginMarker+" frontend.env", deploycontract.EndMarker, deploycontract.RenderEnv(deploycontract.TargetECSFrontend, ""))
	registrations, err := deploycontract.RenderRegistrations()
	if err != nil {
		t.Fatal(err)
	}
	check("deploy/ecs/deploy.sh", deploycontract.SQLBeginMarker+" registration", deploycontract.SQLEndNamed("registration"), registrations)
	check("deploy/helm/iam/templates/configmap.yaml", deploycontract.BeginMarker, deploycontract.EndMarker, deploycontract.RenderConfigMapYAML())
	check("configs/private.env.example", deploycontract.BeginMarker, deploycontract.EndMarker, deploycontract.RenderEnv(deploycontract.TargetEnvPrivate, "private"))
	check("configs/saas.env.example", deploycontract.BeginMarker, deploycontract.EndMarker, deploycontract.RenderEnv(deploycontract.TargetEnvSaaS, "saas"))

	consoleTS, err := os.ReadFile(filepath.Join(root, "apps/console-web/src/runtime-config.ts"))
	if err != nil {
		t.Fatal(err)
	}
	pagesTS, err := os.ReadFile(filepath.Join(root, "apps/pages-web/src/runtime-config.ts"))
	if err != nil {
		t.Fatal(err)
	}
	shared := deploycontract.RenderFrontendRuntimeTS()
	for name, content := range map[string][]byte{"console": consoleTS, "pages": pagesTS} {
		block, ok := deploycontract.Block(string(content), deploycontract.TSBegin, deploycontract.TSEnd)
		if !ok {
			t.Fatalf("%s runtime-config.ts: missing generated block", name)
		}
		want, _ := deploycontract.Block(shared, deploycontract.TSBegin, deploycontract.TSEnd)
		if block != want {
			t.Errorf("%s runtime-config.ts: generated reader drifted from manifest", name)
		}
	}
}

// appsColumns parses the apps table shape from the initial migrations and all
// later ADD COLUMN migrations, for both dialects.
func appsColumns(t *testing.T, root string) map[string]struct{} {
	t.Helper()
	cols := map[string]struct{}{}
	files := []string{
		"migrations/postgres/000001_init.up.sql",
		"migrations/postgres/000019_oidc_client_policy.up.sql",
		"migrations/postgres/000021_backchannel_logout.up.sql",
		"migrations/postgres/000035_app_builtin.up.sql",
		"migrations/mysql/000001_init.up.sql",
		"migrations/mysql/000019_oidc_client_policy.up.sql",
		"migrations/mysql/000021_backchannel_logout.up.sql",
		"migrations/mysql/000035_app_builtin.up.sql",
	}
	create := regexp.MustCompile(`(?is)CREATE TABLE apps \((.*?)\);`)
	addCol := regexp.MustCompile(`(?i)ALTER TABLE apps ADD COLUMN (?:IF NOT EXISTS )?([a-z_][a-z0-9_]*)`)
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v (run migrations before this test)", rel, err)
		}
		body := string(data)
		for _, m := range create.FindAllStringSubmatch(body, -1) {
			re := regexp.MustCompile(`(?m)^\s*([a-z_][a-z0-9_]*)\s+`)
			for _, line := range re.FindAllStringSubmatch(m[1], -1) {
				switch line[1] {
				case "unique", "primary", "constraint", "key", "check", "foreign":
					continue
				}
				cols[line[1]] = struct{}{}
			}
		}
		for _, m := range addCol.FindAllStringSubmatch(body, -1) {
			cols[m[1]] = struct{}{}
		}
	}
	return cols
}

func TestRegistrationInsertMatchesMigrations(t *testing.T) {
	root, err := deploycontract.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	cols := appsColumns(t, root)
	for _, col := range deploycontract.RegistrationColumns {
		if _, ok := cols[col]; !ok {
			t.Errorf("registration column %q does not exist in migrations", col)
		}
	}
	for _, col := range deploycontract.RegistrationUpsertColumns {
		if _, ok := cols[col]; !ok {
			t.Errorf("upsert column %q does not exist in migrations", col)
		}
	}

	deploy, err := os.ReadFile(filepath.Join(root, "deploy/ecs/deploy.sh"))
	if err != nil {
		t.Fatal(err)
	}
	insertCols := regexp.MustCompile(`(?i)INSERT INTO apps \(([^)]*)\)`)
	matches := insertCols.FindAllStringSubmatch(string(deploy), -1)
	if len(matches) == 0 {
		t.Fatal("deploy.sh contains no inline apps INSERT")
	}
	seen := map[string]struct{}{}
	for _, m := range matches {
		for _, col := range strings.Split(m[1], ",") {
			col = strings.TrimSpace(col)
			if col == "" {
				continue
			}
			seen[col] = struct{}{}
			if _, ok := cols[col]; !ok {
				t.Errorf("inline INSERT column %q does not exist in migrations", col)
			}
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := append([]string(nil), deploycontract.RegistrationColumns...)
	sort.Strings(want)
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Errorf("inline INSERT columns drifted from contract: got %v want %v", keys, want)
	}
}

func TestRegistrationRenderPreservesConflictSemantics(t *testing.T) {
	pages, err := deploycontract.RenderInsert("pages")
	if err != nil {
		t.Fatal(err)
	}
	console, err := deploycontract.RenderInsert("console")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pages, "name=EXCLUDED.name") {
		t.Error("pages INSERT must keep refreshing name on conflict")
	}
	if strings.Contains(console, "name=EXCLUDED.name") {
		t.Error("console INSERT must not refresh name on conflict")
	}
	for _, sql := range []string{pages, console} {
		if !strings.Contains(sql, "is_builtin") || !strings.Contains(sql, "'true'") {
			t.Error("deployment-owned clients must be registered as builtin")
		}
	}
	deploy, err := os.ReadFile(filepath.Join(rootPath(t), "deploy/ecs/deploy.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// A CRLF checkout must not be treated as a contract drift.
	deployText := strings.ReplaceAll(string(deploy), "\r\n", "\n")
	for _, want := range []string{pages, console} {
		if !strings.Contains(deployText, strings.TrimSpace(want)) {
			t.Error("deploy.sh registration INSERT drifted from contract rendering")
		}
	}
}

func rootPath(t *testing.T) string {
	t.Helper()
	root, err := deploycontract.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// Edge nginx and the frontend proxies must never append client-supplied
// X-Forwarded-For values. The edge overwrites with the direct peer; frontend
// containers resolve the real client through TRUSTED_PROXIES via realip and
// then overwrite again before forwarding to auth/admin.
func TestNginxOverwritesForwardedFor(t *testing.T) {
	root := rootPath(t)
	nginxFiles := []string{
		"deploy/ecs/nginx.conf.template",
		"deploy/docker/nginx-pages.conf",
		"deploy/docker/nginx-console.conf",
	}
	for _, rel := range nginxFiles {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if strings.Contains(text, "$proxy_add_x_forwarded_for") {
			t.Errorf("%s still appends client-supplied X-Forwarded-For", rel)
		}
		if !strings.Contains(text, "proxy_set_header X-Forwarded-For $remote_addr;") {
			t.Errorf("%s must overwrite X-Forwarded-For with $remote_addr", rel)
		}
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, "proxy_set_header X-Forwarded-For") &&
				!strings.Contains(line, "$remote_addr") {
				t.Errorf("%s forwards non-overwritten X-Forwarded-For line: %s", rel, strings.TrimSpace(line))
			}
		}
	}
	for _, rel := range nginxFiles[1:] {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, want := range []string{
			"real_ip_header X-Forwarded-For;",
			"real_ip_recursive on;",
			"include /usr/share/nginx/config/realip.conf;",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %q for trusted-upstream realip", rel, want)
			}
		}
	}
}

var nginxSecurityHeaders = []string{
	"Strict-Transport-Security",
	"Content-Security-Policy",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

// nginxEnclosingBlock returns the brace-matched location block around line at.
// nginx drops the inherited add_header set as soon as a child defines its own
// add_header, so the caller uses this to prove that every location which adds
// a header repeats the security baseline.
func nginxEnclosingBlock(lines []string, at int) string {
	locationLine := regexp.MustCompile(`^\s*location\b`)
	start := -1
	for i := at; i >= 0; i-- {
		if locationLine.MatchString(lines[i]) {
			start = i
			break
		}
	}
	if start < 0 {
		return ""
	}
	depth := 0
	for i := start; i < len(lines); i++ {
		depth += strings.Count(lines[i], "{")
		depth -= strings.Count(lines[i], "}")
		if depth == 0 && i > start {
			return strings.Join(lines[start:i+1], "\n")
		}
	}
	return strings.Join(lines[start:], "\n")
}

func isSecurityHeader(line string) bool {
	for _, name := range nginxSecurityHeaders {
		if strings.Contains(line, name) {
			return true
		}
	}
	return false
}

// Edge nginx terminates TLS and the frontend images terminate plain HTTP behind
// an ingress. All three must emit the browser security baseline, bound request
// bodies and proxy timeouts, forward the original Host, and (edge only) harden
// TLS and refuse unknown virtual hosts instead of serving a default site.
func TestNginxSecurityHardening(t *testing.T) {
	root := rootPath(t)
	// Edge nginx terminates TLS itself; the container configs do not.
	for _, tc := range []struct {
		rel  string
		edge bool
	}{
		{"deploy/ecs/nginx.conf.template", true},
		{"deploy/docker/nginx-pages.conf", false},
		{"deploy/docker/nginx-console.conf", false},
	} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(tc.rel)))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, want := range []string{
			"server_tokens off;",
			"client_max_body_size 2m;",
			"proxy_connect_timeout 5s;",
			"proxy_send_timeout 60s;",
			"proxy_read_timeout 60s;",
			`Strict-Transport-Security "max-age=31536000" always;`,
			`X-Frame-Options "DENY" always;`,
			`X-Content-Type-Options "nosniff" always;`,
			`Referrer-Policy "strict-origin-when-cross-origin" always;`,
			`Permissions-Policy "geolocation=(), microphone=(), camera=(), payment=(), usb=()" always;`,
			"default-src 'self'",
			"script-src 'self'",
			"object-src 'none'",
			"frame-ancestors 'none'",
			"base-uri 'self'",
			"connect-src 'self' https:",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing security directive %q", tc.rel, want)
			}
		}

		// Every proxy_pass hop must preserve the external Host so OIDC issuer,
		// redirect_uri and cookie host stay the public origin.
		if got, want := strings.Count(text, "proxy_pass "), strings.Count(text, "proxy_set_header Host $host;"); got != want {
			t.Errorf("%s has %d proxy_pass but %d Host forwards", tc.rel, got, want)
		}

		// A location that adds any header must repeat the whole baseline, since
		// defining one add_header discards the inherited set.
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			if !strings.Contains(line, "add_header") || isSecurityHeader(line) {
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			block := nginxEnclosingBlock(lines, i)
			for _, name := range nginxSecurityHeaders {
				if !strings.Contains(block, name) {
					t.Errorf("%s location adding %q drops inherited %s",
						tc.rel, strings.TrimSpace(line), name)
				}
			}
		}

		if !tc.edge {
			continue
		}
		for _, want := range []string{
			"listen 443 ssl default_server;",
			"return 444;",
			"ssl_protocols TLSv1.2 TLSv1.3;",
			"ssl_ciphers 'ECDHE-",
			"ssl_prefer_server_ciphers on;",
			"ssl_session_cache shared:SSL:",
			"ssl_session_timeout 1d;",
			"ssl_session_tickets off;",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing TLS/catch-all hardening %q", tc.rel, want)
			}
		}
	}
}

// Every deployed topology must configure TRUSTED_PROXIES with the proxy CIDR:
// otherwise Gin ignores X-Forwarded-For and all clients collapse to one proxy
// IP (global rate-limit bucket and wrong audit/ABAC IPs).
func TestTrustedProxiesConfiguredForDeployments(t *testing.T) {
	root := rootPath(t)
	for _, rel := range []string{
		"deploy/helm/iam/values.yaml",
		"deploy/helm/iam/values-saas.yaml",
		"deploy/helm/iam/values-private.yaml",
	} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		re := regexp.MustCompile(`(?m)^\s*trustedProxies:\s*"([^"]*)"`)
		m := re.FindStringSubmatch(string(data))
		if len(m) != 2 || strings.TrimSpace(m[1]) == "" {
			t.Errorf("%s must set a non-empty config.trustedProxies CIDR", rel)
		}
	}
	for _, target := range []deploycontract.Target{deploycontract.TargetECSRuntime, deploycontract.TargetECSFrontend} {
		found := false
		for _, line := range strings.Split(deploycontract.RenderEnv(target, ""), "\n") {
			if !strings.HasPrefix(line, "TRUSTED_PROXIES=") {
				continue
			}
			found = true
			if strings.TrimSpace(strings.TrimPrefix(line, "TRUSTED_PROXIES=")) == "" {
				t.Errorf("%s renders empty TRUSTED_PROXIES", target)
			}
		}
		if !found {
			t.Errorf("%s does not render TRUSTED_PROXIES", target)
		}
	}
	deploy, err := os.ReadFile(filepath.Join(root, "deploy/ecs/deploy.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(deploy), `docker network inspect "$NETWORK"`) {
		t.Error("deploy.sh must derive the proxy network CIDR from the Docker network for TRUSTED_PROXIES")
	}
}

func TestPrivateEnvExcludedFromSyncAndBuild(t *testing.T) {
	root := rootPath(t)
	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	requireLines := func(rel, content string, want ...string) {
		t.Helper()
		lines := map[string]struct{}{}
		for _, line := range strings.Split(content, "\n") {
			lines[strings.TrimSpace(line)] = struct{}{}
		}
		for _, w := range want {
			if _, ok := lines[w]; !ok {
				t.Errorf("%s must contain %q", rel, w)
			}
		}
	}
	requireLines(".gitignore", read(".gitignore"), ".env", ".env.*", "deploy/ecs/test-env.env")
	requireLines(".dockerignore", read(".dockerignore"), ".env", ".env.*", "deploy/ecs/test-env.env")
	requireLines("deploy/ecs/deploy.sh", read("deploy/ecs/deploy.sh"),
		"--exclude '.env' \\",
		"--exclude '.env.*' \\",
		"--exclude 'deploy/ecs/test-env.env' \\",
	)

	// Server addresses and personal home paths belong in the ignored
	// deploy/ecs/test-env.env, never in tracked deployment defaults.
	personalPath := regexp.MustCompile(`/Users/[A-Za-z0-9._-]+/`)
	ipv4 := regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	for _, rel := range []string{"deploy/ecs/deploy.sh", "deploy/ecs/test-env.env.example"} {
		content := read(rel)
		if personalPath.MatchString(content) {
			t.Errorf("%s hardcodes a personal home path; use $HOME or config", rel)
		}
		for _, ip := range ipv4.FindAllString(content, -1) {
			if ip == "127.0.0.1" || ip == "0.0.0.0" {
				continue // loopback/bind literals are not server addresses
			}
			t.Errorf("%s hardcodes server IPv4 %s; keep server addresses in local test-env.env", rel, ip)
		}
	}
}

// Every runtime image must switch to a non-root USER in its final stage;
// otherwise containers run as root when the orchestrator does not override it.
func TestDockerfilesRunAsNonRoot(t *testing.T) {
	root := rootPath(t)
	userLine := regexp.MustCompile(`(?m)^\s*USER\s+(\S+)\s*$`)
	for _, rel := range []string{
		"deploy/docker/Dockerfile.auth",
		"deploy/docker/Dockerfile.admin",
		"deploy/docker/Dockerfile.worker",
		"deploy/docker/Dockerfile.migrate",
		"deploy/docker/Dockerfile.pages",
		"deploy/docker/Dockerfile.console",
	} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		stages := strings.Split(string(data), "\nFROM ")
		final := stages[len(stages)-1]
		// Docker builds use the last USER in a stage as the runtime user; an
		// earlier USER root may be needed for chown before dropping privileges.
		matches := userLine.FindAllStringSubmatch(final, -1)
		if len(matches) == 0 {
			t.Errorf("%s final stage has no USER; containers would run as root", rel)
			continue
		}
		user := matches[len(matches)-1][1]
		if user == "root" || user == "0" || strings.HasPrefix(user, "0:") {
			t.Errorf("%s final stage runs as root USER %s", rel, user)
		}
	}
}

// ECS runtime services inherit the image's non-root user and never receive the
// root-only seed file. Only the one-shot --initialize-only container reads it.
func TestECSServicesRunAsNonRootAndSeedOnlyInInitializer(t *testing.T) {
	root := rootPath(t)
	composeData, err := os.ReadFile(filepath.Join(root, "deploy", "ecs", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	compose := string(composeData)
	if regexp.MustCompile(`(?m)^\s*user:\s*["']?(?:0:0|0|root)["']?\s*$`).MatchString(compose) {
		t.Error("deploy/ecs/docker-compose.yml overrides a service to run as root")
	}
	for _, forbidden := range []string{"IAM_SEED_FILE", "seed.dev.json"} {
		if strings.Contains(compose, forbidden) {
			t.Errorf("deploy/ecs/docker-compose.yml must not wire %s into runtime services", forbidden)
		}
	}

	deployData, err := os.ReadFile(filepath.Join(root, "deploy", "ecs", "deploy.sh"))
	if err != nil {
		t.Fatal(err)
	}
	deploy := string(deployData)
	for _, want := range []string{
		`--initialize-only`,
		`-v "$SEED_FILE:/etc/iam/seed.dev.json:ro"`,
		`-e IAM_SEED_FILE=/etc/iam/seed.dev.json`,
	} {
		if !strings.Contains(deploy, want) {
			t.Errorf("deploy/ecs/deploy.sh one-shot initializer must pass %q", want)
		}
	}
	for _, line := range strings.Split(deploycontract.RenderEnv(deploycontract.TargetECSRuntime, ""), "\n") {
		if strings.HasPrefix(line, "IAM_SEED_FILE=") {
			t.Error("ECS runtime env must not inject IAM_SEED_FILE into long-running services")
		}
	}
	if !strings.Contains(deploycontract.RenderECSBlacklist(), "IAM_SEED_FILE") {
		t.Error("ECS runtime env blacklist must strip inherited IAM_SEED_FILE")
	}
}

// Helm Deployments and the migration Job must carry non-root pod and container
// security contexts (read-only root filesystem, no privilege escalation, drop ALL).
func TestHelmWorkloadsHaveSecurityContexts(t *testing.T) {
	root := rootPath(t)
	dir := filepath.Join(root, "deploy", "helm", "iam", "templates")
	for _, name := range []string{
		"auth-deployment.yaml",
		"admin-deployment.yaml",
		"worker-deployment.yaml",
		"pages-deployment.yaml",
		"console-deployment.yaml",
		"migration-job.yaml",
	} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if !strings.Contains(text, `include "iam.podSecurityContext"`) &&
			!strings.Contains(text, `include "iam.webPodSecurityContext"`) {
			t.Errorf("deploy/helm/iam/templates/%s lacks a non-root pod securityContext", name)
		}
		if !strings.Contains(text, `include "iam.containerSecurityContext"`) {
			t.Errorf("deploy/helm/iam/templates/%s lacks the hardened container securityContext", name)
		}
	}
	migration, err := os.ReadFile(filepath.Join(dir, "migration-job.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migration), `include "iam.podSecurityContext"`) {
		t.Error("migration Job must use the non-root Go pod securityContext")
	}
}

// Helm must keep credential-bearing broker/Redis URLs in Secret, default prod
// DB connections to TLS, enable gRPC mTLS in prod profiles, reject insecure
// prod ingress rendering, and never expose admin without a source allowlist.
func TestHelmSensitiveConfigAndProdHardening(t *testing.T) {
	root := rootPath(t)
	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	for _, name := range []string{"RABBITMQ_URL", "REDIS_URL"} {
		key, ok := deploycontract.ByName(name)
		if !ok {
			t.Fatalf("%s missing from deployment contract", name)
		}
		if !deploycontract.HasTarget(key, deploycontract.TargetHelmSecret) {
			t.Errorf("%s must target Helm Secret", name)
		}
		if deploycontract.HasTarget(key, deploycontract.TargetHelmConfigMap) {
			t.Errorf("%s must not be injected through the Helm ConfigMap", name)
		}
	}
	configMap := deploycontract.RenderConfigMapYAML()
	for _, forbidden := range []string{"RABBITMQ_URL:", "REDIS_URL:"} {
		if strings.Contains(configMap, forbidden) {
			t.Errorf("rendered ConfigMap must not contain %s", forbidden)
		}
	}
	secret := read("deploy/helm/iam/templates/secret.yaml")
	for _, want := range []string{"RABBITMQ_URL:", "REDIS_URL:"} {
		if !strings.Contains(secret, want) {
			t.Errorf("secret.yaml must inject %s", want)
		}
	}

	dsn, ok := deploycontract.ByName("DB_DSN")
	if !ok {
		t.Fatal("DB_DSN missing from deployment contract")
	}
	for _, value := range []string{dsn.Default, dsn.HelmDefault, dsn.ProfileOverrides["saas"]} {
		if !strings.Contains(value, "sslmode=require") {
			t.Errorf("DB_DSN default %q must require TLS (sslmode=require)", value)
		}
		if strings.Contains(value, "sslmode=disable") {
			t.Errorf("DB_DSN default %q must not disable TLS", value)
		}
	}
	for _, rel := range []string{
		"deploy/helm/iam/values.yaml",
		"deploy/helm/iam/values-saas.yaml",
		"deploy/helm/iam/values-private.yaml",
		"configs/private.env.example",
		"configs/saas.env.example",
	} {
		if strings.Contains(read(rel), "sslmode=disable") {
			t.Errorf("%s must not ship a sslmode=disable default", rel)
		}
	}

	for _, rel := range []string{
		"deploy/helm/iam/values.yaml",
		"deploy/helm/iam/values-saas.yaml",
		"deploy/helm/iam/values-private.yaml",
	} {
		content := read(rel)
		configIdx := strings.Index(content, "config:")
		secretsIdx := strings.Index(content, "secrets:")
		mqIdx := strings.Index(content, "rabbitmqURL:")
		if configIdx < 0 || secretsIdx < 0 || mqIdx < 0 {
			t.Fatalf("%s must declare config, secrets and rabbitmqURL", rel)
		}
		if mqIdx < secretsIdx || (configIdx < mqIdx && mqIdx < secretsIdx) {
			t.Errorf("%s must place rabbitmqURL under secrets, not config", rel)
		}
	}

	helpers := read("deploy/helm/iam/templates/_helpers.tpl")
	for _, want := range []string{
		`define "iam.validate"`,
		`fail "grpcTLS.enabled must be true when config.appEnv is prod"`,
		`fail "ingress.tls must not be empty when config.appEnv is prod and ingress.enabled is true"`,
		`contains "sslmode=disable"`,
		`ingress.admin.allowedCIDRs`,
		`define "iam.grpcTLSSecretName"`,
	} {
		if !strings.Contains(helpers, want) {
			t.Errorf("_helpers.tpl must guard %q", want)
		}
	}
	if !strings.Contains(read("deploy/helm/iam/templates/configmap.yaml"), `include "iam.validate"`) {
		t.Error("configmap.yaml must execute iam.validate before rendering")
	}

	for _, name := range []string{"auth-deployment.yaml", "admin-deployment.yaml"} {
		text := read("deploy/helm/iam/templates/" + name)
		for _, want := range []string{`include "iam.grpcTLSVolumeMount"`, `include "iam.grpcTLSVolumes"`} {
			if !strings.Contains(text, want) {
				t.Errorf("%s must mount the gRPC TLS secret (%s)", name, want)
			}
		}
	}
	grpcSecret := read("deploy/helm/iam/templates/grpc-tls-secret.yaml")
	for _, want := range []string{"tls.crt:", "tls.key:", "ca.crt:", "grpcTLS.existingSecret"} {
		if !strings.Contains(grpcSecret, want) {
			t.Errorf("grpc-tls-secret.yaml must render %s", want)
		}
	}
	configMapTemplate := read("deploy/helm/iam/templates/configmap.yaml")
	for _, want := range []string{
		`ternary "/etc/iam/grpc-tls/tls.crt" "" .Values.grpcTLS.enabled`,
		`ternary "/etc/iam/grpc-tls/tls.key" "" .Values.grpcTLS.enabled`,
		`ternary "/etc/iam/grpc-tls/ca.crt" "" .Values.grpcTLS.enabled`,
	} {
		if !strings.Contains(configMapTemplate, want) {
			t.Errorf("configmap.yaml must switch gRPC TLS paths by grpcTLS.enabled (%s)", want)
		}
	}
	for _, rel := range []string{"deploy/helm/iam/values-saas.yaml", "deploy/helm/iam/values-private.yaml"} {
		content := read(rel)
		if !regexp.MustCompile(`(?m)^grpcTLS:\s*$`).MatchString(content) ||
			!regexp.MustCompile(`(?m)^\s+enabled:\s*true\s*$`).MatchString(content) {
			t.Errorf("%s must enable gRPC TLS", rel)
		}
		if regexp.MustCompile(`(?m)^\s*tls:\s*\[\]\s*$`).MatchString(content) {
			t.Errorf("%s must not render ingress with empty tls", rel)
		}
		if !regexp.MustCompile(`(?m)^\s+tls:\s*$`).MatchString(content) ||
			!strings.Contains(content, "secretName:") {
			t.Errorf("%s must configure ingress TLS", rel)
		}
	}

	ingress := read("deploy/helm/iam/templates/ingress.yaml")
	if strings.Contains(ingress, "hosts.admin") || strings.Contains(ingress, "-admin") {
		t.Error("public ingress.yaml must not expose admin-apiserver")
	}
	adminIngress := read("deploy/helm/iam/templates/admin-ingress.yaml")
	for _, want := range []string{
		"ingress.admin",
		"whitelist-source-range",
		`join "," $admin.allowedCIDRs`,
		"hosts.admin",
		"-admin",
	} {
		if !strings.Contains(adminIngress, want) {
			t.Errorf("admin-ingress.yaml must restrict admin exposure (%s)", want)
		}
	}
	values := read("deploy/helm/iam/values.yaml")
	if !regexp.MustCompile(`(?ms)^ingress:.*?^\s+admin:\s*\n\s+enabled:\s*false\s*\n\s+allowedCIDRs:\s*\[\]`).MatchString(values) {
		t.Error("values.yaml must keep admin ingress disabled by default with an explicit allowlist field")
	}
}

// INFRA-11: ports, client ids, SaaS hosted-page URL and unused Helm keys must
// stay aligned across Dockerfiles, Go defaults and Helm templates/values.
func TestDeploymentWiringAligned(t *testing.T) {
	root := rootPath(t)
	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if !strings.Contains(read("deploy/docker/Dockerfile.auth"), "EXPOSE 8080 18090") {
		t.Error("Dockerfile.auth EXPOSE must match the Go default AUTH_ADDR=:8080 and gRPC :18090")
	}
	if !strings.Contains(read("deploy/docker/Dockerfile.admin"), "EXPOSE 8081") {
		t.Error("Dockerfile.admin EXPOSE must match the Go default ADMIN_ADDR=:8081")
	}
	for _, rel := range []string{
		"deploy/helm/iam/templates/auth-deployment.yaml",
		"deploy/helm/iam/templates/admin-deployment.yaml",
		"deploy/helm/iam/templates/worker-deployment.yaml",
	} {
		text := read(rel)
		if !strings.Contains(text, `include "iam.listenPort"`) {
			t.Errorf("%s must derive containerPort from configured listen addr", rel)
		}
		for _, hardcoded := range []string{"containerPort: 18080", "containerPort: 18081", "containerPort: 8082"} {
			if strings.Contains(text, hardcoded) {
				t.Errorf("%s still hardcodes %s", rel, hardcoded)
			}
		}
	}
	saas := read("deploy/helm/iam/values-saas.yaml")
	if strings.Contains(saas, "localhost:5173") {
		t.Error("values-saas.yaml must not leave pagesBaseURL on localhost")
	}
	if !strings.Contains(saas, `pagesBaseURL: "https://pages.example.com"`) {
		t.Error("values-saas.yaml must set a public https pagesBaseURL")
	}
	pagesClient, _ := deploycontract.ByName("PAGES_CLIENT_ID")
	consoleClient, _ := deploycontract.ByName("CONSOLE_CLIENT_ID")
	if pagesClient.Default == consoleClient.Default {
		t.Errorf("PAGES_CLIENT_ID and CONSOLE_CLIENT_ID share default %q", pagesClient.Default)
	}
	if pagesClient.Default != "pages-web" {
		t.Errorf("PAGES_CLIENT_ID default = %q, want pages-web", pagesClient.Default)
	}
	if !strings.Contains(read("deploy/helm/iam/templates/pages-deployment.yaml"), ".Values.config.pagesClientID") {
		t.Error("pages-deployment must use pagesClientID")
	}
	consoleDeployment := read("deploy/helm/iam/templates/console-deployment.yaml")
	if !strings.Contains(consoleDeployment, ".Values.config.consoleClientID") {
		t.Error("console-deployment must use consoleClientID")
	}
	if strings.Contains(consoleDeployment, ".Values.config.pagesClientID") {
		t.Error("console-deployment must not share pagesClientID")
	}
	if !regexp.MustCompile(`(?m)- name: CONSOLE_ADMIN_BASE\s*\n\s*value: ""`).MatchString(consoleDeployment) {
		t.Error("console-deployment must set CONSOLE_ADMIN_BASE empty for the same-origin nginx proxy")
	}
	values := read("deploy/helm/iam/values.yaml")
	for _, forbidden := range []string{"authGRPCTarget:", "consoleOrigin:"} {
		if strings.Contains(values, forbidden) {
			t.Errorf("values.yaml still declares unused key %s", forbidden)
		}
	}
	for _, rel := range []string{"deploy/helm/iam/values-saas.yaml", "deploy/helm/iam/values-private.yaml"} {
		if strings.Contains(read(rel), "consoleOrigin:") {
			t.Errorf("%s still declares unused consoleOrigin", rel)
		}
	}
	smtpFromName, _ := deploycontract.ByName("SMTP_FROM_NAME")
	hasWorker := false
	for _, c := range smtpFromName.Consumers {
		if c == "worker" {
			hasWorker = true
		}
	}
	if !hasWorker {
		t.Error("SMTP_FROM_NAME must declare worker as a consumer")
	}
	if !strings.Contains(read("apps/worker/cmd/worker/config.go"), "SMTP_FROM_NAME") {
		t.Error("worker config must read SMTP_FROM_NAME")
	}
}

// INFRA-12: Helm workloads must have default resources, HPA-safe replicas,
// PDB/anti-affinity/preStop, real HTTP probes and no mounted SA tokens.
func TestHelmReliabilityDefaults(t *testing.T) {
	root := rootPath(t)
	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	values := read("deploy/helm/iam/values.yaml")
	if got := strings.Count(values, "requests:\n      cpu:"); got < 5 {
		t.Errorf("values.yaml defines default resource requests for %d components, want 5", got)
	}
	if !strings.Contains(values, "pdb:\n  enabled: true\n  minAvailable: 1") {
		t.Error("values.yaml must enable PDB defaults")
	}
	if !strings.Contains(values, "auditCheckpoint:") {
		t.Error("values.yaml must expose worker.auditCheckpoint volume option")
	}
	helpers := read("deploy/helm/iam/templates/_helpers.tpl")
	for _, want := range []string{`define "iam.listenPort"`, `define "iam.antiAffinity"`, "podAntiAffinity"} {
		if !strings.Contains(helpers, want) {
			t.Errorf("_helpers.tpl missing %q", want)
		}
	}
	for _, rel := range []string{
		"deploy/helm/iam/templates/auth-deployment.yaml",
		"deploy/helm/iam/templates/admin-deployment.yaml",
		"deploy/helm/iam/templates/pages-deployment.yaml",
	} {
		text := read(rel)
		if !strings.Contains(text, "{{- if not .Values.hpa.enabled }}") {
			t.Errorf("%s must omit spec.replicas when HPA is enabled", rel)
		}
	}
	for _, rel := range []string{
		"deploy/helm/iam/templates/auth-deployment.yaml",
		"deploy/helm/iam/templates/admin-deployment.yaml",
		"deploy/helm/iam/templates/worker-deployment.yaml",
		"deploy/helm/iam/templates/pages-deployment.yaml",
		"deploy/helm/iam/templates/console-deployment.yaml",
	} {
		text := read(rel)
		for _, want := range []string{
			"automountServiceAccountToken: false",
			"preStop:",
			"/readyz",
			"/healthz",
			`include "iam.antiAffinity"`,
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %q", rel, want)
			}
		}
	}
	pdb := read("deploy/helm/iam/templates/poddisruption-budget.yaml")
	for _, want := range []string{"PodDisruptionBudget", "minAvailable", "iam.componentSelectorLabels"} {
		if !strings.Contains(pdb, want) {
			t.Errorf("poddisruption-budget.yaml missing %q", want)
		}
	}
	if !strings.Contains(read("deploy/helm/iam/templates/serviceaccount.yaml"), "automountServiceAccountToken: false") {
		t.Error("ServiceAccount must disable automountServiceAccountToken")
	}
	if !strings.Contains(read("deploy/helm/iam/templates/worker-deployment.yaml"), "AUDIT_CHECKPOINT_FILE") {
		t.Error("worker deployment must support AUDIT_CHECKPOINT_FILE with a writable volume")
	}
	for _, rel := range []string{
		"apps/auth-service/internal/authapp/build.go",
		"apps/admin-apiserver/internal/handler/combined.go",
	} {
		text := read(rel)
		for _, want := range []string{"/healthz", "/readyz"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %s endpoint", rel, want)
			}
		}
	}
}

// INFRA-14: deploy.sh must avoid destructive global prune, unsafe interpolation,
// unguarded grep, unmanaged host binaries, expired certs and shallow smoke tests.
func TestECSOperationalSafety(t *testing.T) {
	root := rootPath(t)
	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	deploy := read("deploy/ecs/deploy.sh")
	for _, forbidden := range []string{"docker system prune", "IAM_ECS_DEV_BIN", `"$DEV_BIN"`, "psql -v ON_ERROR_STOP=1 -U iam -d iam"} {
		if strings.Contains(deploy, forbidden) {
			t.Errorf("deploy.sh still contains unsafe pattern %q", forbidden)
		}
	}
	for _, want := range []string{
		"shell_quote",
		"json.dumps",
		"-checkend 2592000",
		`-v tenant="$TENANT"`,
		`-U "$DB_USER" -d "$DB_NAME"`,
		"--profile migrate",
		"/.well-known/openid-configuration",
	} {
		if !strings.Contains(deploy, want) {
			t.Errorf("deploy.sh missing %q", want)
		}
	}
	if !strings.Contains(deploycontract.RenderECSBlacklist(), "|| true") {
		t.Error("ECS runtime env blacklist must guard grep -v under set -euo pipefail")
	}
	compose := read("deploy/ecs/docker-compose.yml")
	for _, service := range []string{"auth-service", "admin-apiserver", "worker", "pages", "console"} {
		re := regexp.MustCompile(`(?ms)^  ` + regexp.QuoteMeta(service) + `:\n.*?^    healthcheck:`)
		if !re.MatchString(compose) {
			t.Errorf("deploy/ecs/docker-compose.yml service %s lacks healthcheck", service)
		}
	}
	if strings.Contains(compose, "nginx:alpine") {
		t.Error("ECS proxy image must be pinned, not nginx:alpine")
	}
	if !strings.Contains(compose, "condition: service_healthy") || !strings.Contains(compose, "migrate:") {
		t.Error("ECS compose must wait for healthy services and provide a migrate service")
	}
}

// INFRA-15: local compose must not expose infra ports publicly, must align
// credentials and must pin tags/healthchecks.
func TestLocalComposeHardening(t *testing.T) {
	root := rootPath(t)
	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	compose := read("docker-compose.yml")
	dev := read("docker-compose.dev.yml")
	for _, file := range []struct{ name, text string }{{"docker-compose.yml", compose}, {"docker-compose.dev.yml", dev}} {
		if strings.Contains(file.text, ":latest") {
			t.Errorf("%s still uses a :latest tag", file.name)
		}
	}
	for _, port := range []string{"5432", "3306", "6379", "5672", "15672"} {
		if strings.Contains(compose, `- "`+port+":"+port+`"`) {
			t.Errorf("docker-compose.yml binds %s to 0.0.0.0", port)
		}
	}
	if !strings.Contains(compose, `pg_isready -U $${POSTGRES_USER:-iam}`) {
		t.Error("postgres healthcheck must use the container's POSTGRES_USER")
	}
	if !strings.Contains(compose, "mysqladmin ping") || !strings.Contains(compose, "rabbitmq-diagnostics") {
		t.Error("mysql/rabbitmq healthchecks are missing")
	}
	if strings.Contains(dev, "POSTGRES_USER: admin") {
		t.Error("docker-compose.dev.yml drifts postgres credentials from the base compose")
	}
	if !strings.Contains(read("Makefile"), "postgres://iam:iam_dev@localhost:5432/iam") {
		t.Error("Makefile E2E DSN must match aligned dev credentials")
	}
}

// INFRA-16/18: Dockerfiles must cache manifests, pin images, expose healthchecks,
// inject binary version, keep templates out of nginx's auto-envsubst directory and
// render JSON with jq; Helm schema/NOTES cover the new packaging surface.
func TestDockerAndChartPackaging(t *testing.T) {
	root := rootPath(t)
	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, rel := range []string{
		"deploy/docker/Dockerfile.auth",
		"deploy/docker/Dockerfile.admin",
		"deploy/docker/Dockerfile.worker",
		"deploy/docker/Dockerfile.migrate",
		"deploy/docker/Dockerfile.pages",
		"deploy/docker/Dockerfile.console",
	} {
		text := read(rel)
		if !strings.Contains(text, "HEALTHCHECK") {
			t.Errorf("%s lacks HEALTHCHECK", rel)
		}
		if strings.Contains(text, ":latest") {
			t.Errorf("%s uses a :latest image tag", rel)
		}
		if strings.Contains(text, "/etc/nginx/templates/") {
			t.Errorf("%s must not copy templates into /etc/nginx/templates", rel)
		}
	}
	for _, rel := range []string{
		"deploy/docker/Dockerfile.auth",
		"deploy/docker/Dockerfile.admin",
		"deploy/docker/Dockerfile.worker",
	} {
		text := read(rel)
		if !strings.Contains(text, "ARG VERSION=dev") || !strings.Contains(text, "-X main.version=${VERSION}") {
			t.Errorf("%s must inject main.version via -ldflags", rel)
		}
		if strings.Contains(text, "COPY apps ./apps\n") && strings.Index(text, "COPY apps ./apps") < strings.Index(text, "go mod download") {
			t.Errorf("%s copies source before dependency download", rel)
		}
	}
	for _, rel := range []string{"deploy/docker/Dockerfile.pages", "deploy/docker/Dockerfile.console"} {
		text := read(rel)
		if strings.Index(text, "COPY apps ./apps") < strings.Index(text, "pnpm install") {
			t.Errorf("%s copies source before pnpm install", rel)
		}
		if !strings.Contains(text, "jq -n") {
			t.Errorf("%s must render config.json with jq", rel)
		}
	}
	notes := read("deploy/helm/iam/templates/NOTES.txt")
	if !strings.Contains(notes, "console-web") {
		t.Error("NOTES.txt omits console")
	}
	var schema map[string]any
	if err := json.Unmarshal([]byte(read("deploy/helm/iam/values.schema.json")), &schema); err != nil {
		t.Fatalf("values.schema.json is not valid JSON: %v", err)
	}
	props, _ := schema["properties"].(map[string]any)
	for _, key := range []string{"secrets", "grpcTLS", "ingress", "auth", "worker"} {
		if _, ok := props[key]; !ok {
			t.Errorf("values.schema.json missing properties.%s", key)
		}
	}
	schemaText := read("deploy/helm/iam/values.schema.json")
	for _, want := range []string{"CHANGE_ME", "sslmode=disable", `"grpcTLS"`, `"resources"`, `"existingSecret"`} {
		if !strings.Contains(schemaText, want) {
			t.Errorf("values.schema.json must validate %s", want)
		}
	}
}
