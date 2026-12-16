package deploycontract

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	BeginMarker = "# BEGIN deploycontract-generated"
	EndMarker   = "# END deploycontract-generated"
	// SQLMarkers are for generated blocks that live inside a SQL heredoc:
	// "#" would be parsed as SQL and break psql, while "--" is valid SQL.
	SQLBeginMarker = "-- BEGIN deploycontract-generated"
	SQLEndMarker   = "-- END deploycontract-generated"
	TSBegin        = "// BEGIN deploycontract-generated"
	TSEnd          = "// END deploycontract-generated"
)

// EndNamed returns the end marker for a named block, e.g. `runtime.env`.
func EndNamed(name string) string { return EndMarker + " " + name }

// SQLEndNamed returns the SQL-comment end marker for a named SQL block.
func SQLEndNamed(name string) string { return SQLEndMarker + " " + name }

func sortKeys(keys []EnvKey) {
	sort.Slice(keys, func(i, j int) bool { return keys[i].Name < keys[j].Name })
}

func sortedNames(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func forTarget(target Target) []EnvKey {
	var out []EnvKey
	for _, k := range EnvKeys {
		if HasTarget(k, target) {
			out = append(out, k)
		}
	}
	sortKeys(out)
	return out
}

// RepoRoot locates the workspace root by walking up from the current working
// directory. It keeps the tests independent of the package's install path.
func RepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("deploycontract: go.work not found above %s", dir)
		}
		dir = parent
	}
}

// Violation describes one contract mismatch in a deployment artifact.
type Violation struct {
	Artifact string
	Message  string
}

func (v Violation) String() string { return v.Artifact + ": " + v.Message }

// RenderEnv renders `KEY=value` lines for one target. Profile selects the
// example value override (private/saas); it is ignored for ECS templates.
func RenderEnv(target Target, profile string) string {
	var b strings.Builder
	for _, k := range forTarget(target) {
		value := k.Default
		if target == TargetECSRuntime || target == TargetECSFrontend {
			value = k.ECSTemplate
			if k.ECSClear {
				continue
			}
		} else if override, ok := k.ProfileOverrides[profile]; ok {
			value = override
		}
		if k.Note != "" && target != TargetECSRuntime && target != TargetECSFrontend {
			fmt.Fprintf(&b, "# %s: %s\n", k.Name, k.Note)
		}
		fmt.Fprintf(&b, "%s=%s\n", k.Name, value)
	}
	return strings.TrimRight(b.String(), "\n")
}

// RenderECSBlacklist renders the grep -E expression used to strip inherited
// keys before deploy.sh writes its canonical runtime.env.
func RenderECSBlacklist() string {
	names := make([]string, 0)
	for _, k := range forTarget(TargetECSRuntime) {
		names = append(names, k.Name)
	}
	return "grep -v -E '^(" + strings.Join(names, "|") + ")=' \\\n  \"$CONFIG_ROOT/runtime.env\" > \"$tmp_env\" || true"
}

// RenderConfigMapYAML renders the ConfigMap data block.
func RenderConfigMapYAML() string {
	var b strings.Builder
	for _, k := range forTarget(TargetHelmConfigMap) {
		expr := k.HelmExpr
		if expr == "" {
			expr = ".Values.config." + k.HelmValue + " | quote"
		}
		fmt.Fprintf(&b, "  %s: {{ %s }}\n", k.Name, expr)
	}
	return strings.TrimRight(b.String(), "\n")
}

// RenderHelmValues renders the config: and secrets: declarations.
func RenderHelmValues() string {
	var b strings.Builder
	b.WriteString("config:\n")
	for _, k := range EnvKeys {
		if !HasTarget(k, TargetHelmConfigMap) && !HasTarget(k, TargetHelmFrontend) {
			continue
		}
		if k.HelmValue == "" {
			continue
		}
		writeValueEntry(&b, k)
	}
	b.WriteString("\n# 敏感配置：create=true 时由 Chart 创建 Secret；也可设 create=false + existingSecret。\n")
	b.WriteString("secrets:\n  create: true\n  existingSecret: \"\"\n")
	for _, k := range EnvKeys {
		if !HasTarget(k, TargetHelmSecret) || k.HelmValue == "" {
			continue
		}
		writeValueEntry(&b, k)
	}
	return strings.TrimRight(b.String(), "\n")
}

func writeValueEntry(b *strings.Builder, k EnvKey) {
	if k.Note != "" {
		fmt.Fprintf(b, "  # %s: %s\n", k.Name, k.Note)
	}
	value := k.Default
	if k.HelmDefaultSet {
		value = k.HelmDefault
	}
	fmt.Fprintf(b, "  %s: %q\n", k.HelmValue, value)
}

// RenderClientJSON renders the /config.json template for one client. The whole
// file is generated (JSON has no comment syntax for fenced blocks).
func RenderClientJSON(key string) (string, error) {
	var c *ClientRegistration
	for i := range Clients {
		if Clients[i].Key == key {
			c = &Clients[i]
			break
		}
	}
	if c == nil {
		return "", fmt.Errorf("deploycontract: unknown client %q", key)
	}
	fields := make([]string, 0, len(c.JSONFields))
	for _, f := range c.JSONFields {
		value, err := json.Marshal("${" + f.EnvVar + "}")
		if err != nil {
			return "", err
		}
		fields = append(fields, fmt.Sprintf("  %q: %s", f.JSONName, value))
	}
	return "{\n" + strings.Join(fields, ",\n") + "\n}\n", nil
}

// RenderInsert renders the idempotent client registration INSERT for one
// client. The conflict update set is preserved per client so existing
// registration semantics (notably pages' name refresh) do not change.
func RenderInsert(key string) (string, error) {
	var c *ClientRegistration
	for i := range Clients {
		if Clients[i].Key == key {
			c = &Clients[i]
			break
		}
	}
	if c == nil {
		return "", fmt.Errorf("deploycontract: unknown client %q", key)
	}
	scopes, _ := json.Marshal(c.Scopes)
	audiences, _ := json.Marshal(c.Audiences)
	// Values that come from deployment configuration are passed as psql
	// variables (:'name' quotes them as SQL literals) so quotes or backslashes
	// in URLs/IDs can never break or inject into the generated SQL.
	redirect := fmt.Sprintf(`('["' || :'%s' || '%s"]')::jsonb`, psqlVar(c.BaseURLVar), c.RedirectPath)
	values := []string{
		fmt.Sprintf(":'tenant' || '%s'", c.IDSuffix),
		":'tenant'",
		fmt.Sprintf(":'%s'", psqlVar(c.ClientIDVar)),
		fmt.Sprintf("'%s'", c.Name),
		redirect,
		`'["authorization_code","refresh_token"]'`,
		"'[]'",
		"'active'", "'public'", "'none'",
		fmt.Sprintf("'%s'", string(scopes)),
		fmt.Sprintf("'%s'", string(audiences)),
		redirect,
		fmt.Sprintf("'%t'", c.Builtin),
	}
	var b strings.Builder
	fmt.Fprintf(&b, "INSERT INTO apps (%s)\n", strings.Join(RegistrationColumns, ", "))
	fmt.Fprintf(&b, "VALUES (%s,\n        %s,\n        %s)\n",
		strings.Join(values[:4], ", "),
		strings.Join(values[4:10], ", "),
		strings.Join(values[10:], ", "))
	updates := make([]string, 0, len(RegistrationUpsertColumns))
	for _, col := range RegistrationUpsertColumns {
		if col == "name" && !c.UpsertName {
			continue
		}
		updates = append(updates, col+"=EXCLUDED."+col)
	}
	updates = append(updates, "status='active'", "updated_at=now()")
	fmt.Fprintf(&b, "ON CONFLICT (tenant_id, client_id) DO UPDATE SET\n  %s;\n", strings.Join(updates, ", "))
	return b.String(), nil
}

func psqlVar(envVar string) string { return strings.ToLower(envVar) }

// RenderRegistrations renders every inline client registration INSERT.
func RenderRegistrations() (string, error) {
	var b strings.Builder
	for _, c := range Clients {
		sql, err := RenderInsert(c.Key)
		if err != nil {
			return "", err
		}
		b.WriteString(sql)
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

// RenderFrontendRuntimeTS renders the shared /config.json reader block that is
// injected into both runtime-config.ts files. Both apps keep their own public
// API; only this declared reader is shared.
func RenderFrontendRuntimeTS() string {
	return `// BEGIN deploycontract-generated
// Shared reader generated from deploycontract's frontend config declaration.
// Both apps keep their own public API and field projection.
export type RuntimeFieldMap<T> = ReadonlyArray<readonly [keyof T, string]>;

export function stringField(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

/** Reads same-origin /config.json and projects declared JSON fields. */
export async function readRuntimeConfig<T extends object>(
  fields: RuntimeFieldMap<T>,
  fetchFn: typeof fetch = fetch,
): Promise<T> {
  try {
    const response = await fetchFn("/config.json", { cache: "no-store" });
    if (!response.ok) return {} as T;
    const body: unknown = await response.json();
    if (!body || typeof body !== "object") return {} as T;
    const raw = body as Record<string, unknown>;
    const out: Record<string, string | undefined> = {};
    for (const [target, source] of fields) {
      out[String(target)] = stringField(raw[source]);
    }
    return out as T;
  } catch {
    return {} as T;
  }
}
// END deploycontract-generated`
}

// ReplaceBlock replaces a fenced generated block in content. It fails when a
// marker is missing so a renamed template can never be silently skipped.
// Content is normalized to LF first: a CRLF checkout would otherwise leave the
// "\r" of the line after the end marker behind and inject a blank line.
func ReplaceBlock(content, begin, end, body string) (string, error) {
	content = normalizeLines(content)
	start := strings.Index(content, begin)
	if start < 0 {
		return "", fmt.Errorf("deploycontract: begin marker %q not found", begin)
	}
	stop := strings.Index(content[start:], end)
	if stop < 0 {
		return "", fmt.Errorf("deploycontract: end marker %q not found", end)
	}
	stop += start
	next := content[stop+len(end):]
	next = strings.TrimLeft(next, "\n")
	return content[:start] + begin + "\n" + body + "\n" + end + "\n" + next, nil
}

// normalizeLines makes generated-block comparison independent of the checkout's
// line-ending style; Windows worktrees with core.autocrlf=true carry CRLF.
func normalizeLines(content string) string {
	return strings.ReplaceAll(content, "\r\n", "\n")
}

// Block extracts a fenced block's body from content.
func Block(content, begin, end string) (string, bool) {
	content = normalizeLines(content)
	start := strings.Index(content, begin)
	if start < 0 {
		return "", false
	}
	start += len(begin)
	stop := strings.Index(content[start:], end)
	if stop < 0 {
		return "", false
	}
	return strings.Trim(content[start:start+stop], "\n"), true
}

// BlockWithMarker finds a named begin marker and its following end marker,
// so multiple generated blocks in one file can be located independently.
func BlockWithMarker(content, marker string) (string, bool) {
	content = normalizeLines(content)
	start := strings.Index(content, marker)
	if start < 0 {
		return "", false
	}
	bodyStart := start + len(marker)
	stop := strings.Index(content[bodyStart:], EndMarker)
	if stop < 0 {
		return "", false
	}
	return strings.Trim(content[bodyStart:bodyStart+stop], "\n"), true
}

var (
	reYAMLKey  = regexp.MustCompile(`(?m)^  ([A-Z][A-Z0-9_]*):`)
	reEnvKey   = regexp.MustCompile(`(?m)^([A-Z][A-Z0-9_]*)=`)
	reEnvName  = regexp.MustCompile(`(?m)^\s*- name: ([A-Z][A-Z0-9_]*)\s*$`)
	reENVLine  = regexp.MustCompile(`(?m)^ENV\s+(.+)$`)
	reENVKey   = regexp.MustCompile(`([A-Z][A-Z0-9_]*)=`)
	reEnvsubst = regexp.MustCompile(`\$\{([A-Z][A-Z0-9_]*)\}`)
)

// dockerENVKeys extracts every KEY declared in Dockerfile ENV instructions,
// including multi-line continuations with several KEY=value pairs per line.
func dockerENVKeys(content string) map[string]struct{} {
	out := map[string]struct{}{}
	joined := strings.ReplaceAll(strings.ReplaceAll(content, "\r\n", "\n"), "\\\n", " ")
	for _, m := range reENVLine.FindAllStringSubmatch(joined, -1) {
		for _, k := range reENVKey.FindAllStringSubmatch(m[1], -1) {
			out[k[1]] = struct{}{}
		}
	}
	return out
}

func namesFrom(re *regexp.Regexp, content string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, m := range re.FindAllStringSubmatch(content, -1) {
		out[m[1]] = struct{}{}
	}
	return out
}

// ValidateArtifacts checks every deployment adapter against the manifest:
// no unknown key is injected, and every declared injection has a source.
func ValidateArtifacts(root string) []Violation {
	var violations []Violation
	declared := map[string]struct{}{}
	for _, k := range EnvKeys {
		declared[k.Name] = struct{}{}
	}

	check := func(rel string, target Target, found map[string]struct{}) {
		artifact := rel
		for name := range found {
			if _, ok := declared[name]; !ok {
				violations = append(violations, Violation{artifact, "unknown injected key " + name})
			}
		}
		for _, k := range forTarget(target) {
			if _, ok := found[k.Name]; !ok {
				violations = append(violations, Violation{artifact, "missing declared key " + k.Name})
			}
		}
	}

	read := func(rel string) string {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			violations = append(violations, Violation{rel, err.Error()})
			return ""
		}
		return string(data)
	}

	check("deploy/helm/iam/templates/configmap.yaml", TargetHelmConfigMap, namesFrom(reYAMLKey, read("deploy/helm/iam/templates/configmap.yaml")))
	check("deploy/helm/iam/templates/secret.yaml", TargetHelmSecret, namesFrom(reYAMLKey, read("deploy/helm/iam/templates/secret.yaml")))

	deployments := map[string]struct{}{}
	for _, rel := range []string{
		"deploy/helm/iam/templates/pages-deployment.yaml",
		"deploy/helm/iam/templates/console-deployment.yaml",
	} {
		for n := range namesFrom(reEnvName, read(rel)) {
			deployments[n] = struct{}{}
		}
	}
	check("deploy/helm/iam/templates/{pages,console}-deployment.yaml", TargetHelmFrontend, deployments)

	ecs := read("deploy/ecs/deploy.sh")
	runtimeBlock, ok1 := BlockWithMarker(ecs, BeginMarker+" runtime.env\n")
	frontendBlock, ok2 := BlockWithMarker(ecs, BeginMarker+" frontend.env\n")
	if !ok1 || !ok2 {
		violations = append(violations, Violation{"deploy/ecs/deploy.sh", "generated env blocks missing"})
	}
	runtimeFound := namesFrom(reEnvKey, runtimeBlock)
	for _, k := range forTarget(TargetECSRuntime) {
		if k.ECSClear {
			continue // stripped by the blacklist, intentionally not re-added
		}
		if _, ok := runtimeFound[k.Name]; !ok {
			violations = append(violations, Violation{"deploy/ecs/deploy.sh runtime.env", "missing declared key " + k.Name})
		}
	}
	for name := range runtimeFound {
		if _, ok := declared[name]; !ok {
			violations = append(violations, Violation{"deploy/ecs/deploy.sh runtime.env", "unknown injected key " + name})
		}
	}
	check("deploy/ecs/deploy.sh frontend.env", TargetECSFrontend, namesFrom(reEnvKey, frontendBlock))

	for rel, target := range map[string]Target{
		"deploy/docker/Dockerfile.pages":   TargetDockerPages,
		"deploy/docker/Dockerfile.console": TargetDockerConsole,
	} {
		data := read(rel)
		found := dockerENVKeys(data)
		// Only envsubst argument lists are runtime env injection; ARG
		// placeholders used by FROM are build-time and belong to the Dockerfile.
		for _, m := range regexp.MustCompile(`envsubst '([^']*)'`).FindAllStringSubmatch(data, -1) {
			for n := range namesFrom(reEnvsubst, m[1]) {
				found[n] = struct{}{}
			}
		}
		check(rel, target, found)
	}

	check("configs/private.env.example", TargetEnvPrivate, namesFrom(reEnvKey, read("configs/private.env.example")))
	check("configs/saas.env.example", TargetEnvSaaS, namesFrom(reEnvKey, read("configs/saas.env.example")))
	check("configs/.env.local.example", TargetEnvLocal, namesFrom(reEnvKey, read("configs/.env.local.example")))

	// values.yaml: camelCase values must correspond 1:1 to declared HelmValue
	// fields, so adding a config value without an env key is caught.
	values := read("deploy/helm/iam/values.yaml")
	foundValues := map[string]struct{}{}
	for _, k := range EnvKeys {
		if k.HelmValue == "" {
			continue
		}
		if _, ok := declared[k.Name]; !ok {
			continue
		}
		re := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(k.HelmValue) + `:`)
		if re.MatchString(values) {
			foundValues[k.Name] = struct{}{}
		}
	}
	for _, k := range EnvKeys {
		if k.HelmValue == "" {
			continue
		}
		injected := HasTarget(k, TargetHelmConfigMap) || HasTarget(k, TargetHelmFrontend) || HasTarget(k, TargetHelmSecret)
		if injected {
			if _, ok := foundValues[k.Name]; !ok {
				violations = append(violations, Violation{"deploy/helm/iam/values.yaml", "missing declared value " + k.HelmValue})
			}
		} else if _, ok := foundValues[k.Name]; ok {
			violations = append(violations, Violation{"deploy/helm/iam/values.yaml", "undeclared value " + k.HelmValue})
		}
	}
	return violations
}
