package scim

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
)

// 标准 filter 支持的比较符；not 是一元逻辑运算符，gt/lt 等比较符未实现。
var supportedOps = map[string]bool{"eq": true, "ne": true, "co": true, "sw": true, "ew": true, "pr": true}

type filterToken struct {
	kind string // word / quoted / lparen / rparen
	text string
}

type filterNode struct {
	attr  string
	op    string
	value string
	logic string // and / or
	left  *filterNode
	right *filterNode
}

func tokenizeFilter(input string) ([]filterToken, error) {
	var out []filterToken
	for i := 0; i < len(input); {
		ch := input[i]
		switch {
		case unicode.IsSpace(rune(ch)):
			i++
		case ch == '(' || ch == ')':
			kind := "lparen"
			if ch == ')' {
				kind = "rparen"
			}
			out = append(out, filterToken{kind: kind})
			i++
		case ch == '"' || ch == '\'':
			quote := ch
			i++
			var buf strings.Builder
			closed := false
			for i < len(input) {
				if input[i] == '\\' && i+1 < len(input) {
					i++
					buf.WriteByte(input[i])
					i++
					continue
				}
				if input[i] == quote {
					closed = true
					i++
					break
				}
				buf.WriteByte(input[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated quoted value")
			}
			out = append(out, filterToken{kind: "quoted", text: buf.String()})
		default:
			start := i
			for i < len(input) && !unicode.IsSpace(rune(input[i])) && input[i] != '(' && input[i] != ')' {
				i++
			}
			out = append(out, filterToken{kind: "word", text: input[start:i]})
		}
	}
	return out, nil
}

func parseFilter(input string) (*filterNode, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, nil
	}
	tokens, err := tokenizeFilter(input)
	if err != nil {
		return nil, err
	}
	p := &filterParser{tokens: tokens}
	node, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.tokens) {
		return nil, fmt.Errorf("unexpected token")
	}
	return node, nil
}

type filterParser struct {
	tokens []filterToken
	pos    int
}

func (p *filterParser) peek() (filterToken, bool) {
	if p.pos >= len(p.tokens) {
		return filterToken{}, false
	}
	return p.tokens[p.pos], true
}

// parseExpr 采用 not > and > or 的优先级（RFC 7644 §3.4.2.2）。
func (p *filterParser) parseExpr() (*filterNode, error) { return p.parseOr() }

func (p *filterParser) parseOr() (*filterNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		tok, ok := p.peek()
		if !ok || tok.kind != "word" || strings.ToLower(tok.text) != "or" {
			break
		}
		p.pos++
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &filterNode{logic: "or", left: left, right: right}
	}
	return left, nil
}

func (p *filterParser) parseAnd() (*filterNode, error) {
	left, err := p.parseTerm()
	if err != nil {
		return nil, err
	}
	for {
		tok, ok := p.peek()
		if !ok || tok.kind != "word" || strings.ToLower(tok.text) != "and" {
			break
		}
		p.pos++
		right, err := p.parseTerm()
		if err != nil {
			return nil, err
		}
		left = &filterNode{logic: "and", left: left, right: right}
	}
	return left, nil
}

func (p *filterParser) parseTerm() (*filterNode, error) {
	tok, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("missing expression")
	}
	if tok.kind == "word" && strings.EqualFold(tok.text, "not") {
		p.pos++
		child, err := p.parseTerm()
		if err != nil {
			return nil, err
		}
		return &filterNode{logic: "not", left: child}, nil
	}
	if tok.kind == "lparen" {
		p.pos++
		node, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		closing, ok := p.peek()
		if !ok || closing.kind != "rparen" {
			return nil, fmt.Errorf("missing closing parenthesis")
		}
		p.pos++
		return node, nil
	}
	if tok.kind != "word" {
		return nil, fmt.Errorf("expected attribute name")
	}
	p.pos++
	node := &filterNode{attr: normalizeAttr(tok.text)}
	opTok, ok := p.peek()
	if !ok || opTok.kind != "word" {
		return nil, fmt.Errorf("expected operator")
	}
	p.pos++
	node.op = strings.ToLower(opTok.text)
	if !supportedOps[node.op] {
		return nil, fmt.Errorf("unsupported operator %q", node.op)
	}
	if node.op == "pr" {
		return node, nil
	}
	valueTok, ok := p.peek()
	if !ok || (valueTok.kind != "word" && valueTok.kind != "quoted") {
		return nil, fmt.Errorf("expected comparison value")
	}
	p.pos++
	node.value = valueTok.text
	return node, nil
}

func normalizeAttr(raw string) string {
	s := strings.Trim(raw, `"'`)
	if idx := strings.LastIndex(s, ":"); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.ToLower(s)
}

// filterValues 把资源打平为属性路径 → 候选值，供 eq/co/sw/pr 等比较。
func filterValues(resource any) map[string][]string {
	values := map[string][]string{}
	add := func(key, value string) {
		key = strings.ToLower(key)
		if value != "" {
			values[key] = append(values[key], value)
		}
	}
	switch v := resource.(type) {
	case scimUser:
		add("id", v.ID)
		add("externalId", v.ExternalID)
		add("userName", v.UserName)
		add("displayName", v.DisplayName)
		add("nickName", v.NickName)
		add("profileUrl", v.ProfileURL)
		add("title", v.Title)
		add("userType", v.UserType)
		add("preferredLanguage", v.PreferredLanguage)
		add("locale", v.Locale)
		add("timezone", v.Timezone)
		add("active", strconv.FormatBool(v.Active))
		add("meta.created", v.Meta.Created)
		add("meta.lastModified", v.Meta.LastModified)
		add("meta.version", v.Meta.Version)
		for _, item := range v.Groups {
			add("groups.value", item.Value)
			add("groups.display", item.Display)
		}
		if v.Name != nil {
			add("name.formatted", v.Name.Formatted)
			add("name.familyName", v.Name.FamilyName)
			add("name.givenName", v.Name.GivenName)
			add("name.middleName", v.Name.MiddleName)
		}
		for _, item := range v.Emails {
			add("emails.value", item.Value)
			add("emails.type", item.Type)
			add("emails.display", item.Display)
		}
		for _, item := range v.PhoneNumbers {
			add("phoneNumbers.value", item.Value)
			add("phoneNumbers.type", item.Type)
		}
	case scimGroup:
		add("id", v.ID)
		add("externalId", v.ExternalID)
		add("displayName", v.DisplayName)
		add("meta.created", v.Meta.Created)
		add("meta.lastModified", v.Meta.LastModified)
		add("meta.version", v.Meta.Version)
		for _, item := range v.Members {
			add("members.value", item.Value)
			add("members.display", item.Display)
			add("members.type", item.Type)
		}
	}
	return values
}

func (n *filterNode) match(values map[string][]string) bool {
	if n == nil {
		return true
	}
	if n.logic != "" {
		switch n.logic {
		case "not":
			return !n.left.match(values)
		case "and":
			return n.left.match(values) && n.right.match(values)
		default:
			return n.left.match(values) || n.right.match(values)
		}
	}
	candidates := values[n.attr]
	switch n.op {
	case "pr":
		return len(candidates) > 0
	case "eq":
		for _, c := range candidates {
			if strings.EqualFold(c, n.value) {
				return true
			}
		}
	case "ne":
		for _, c := range candidates {
			if strings.EqualFold(c, n.value) {
				return false
			}
		}
		return true
	case "co", "sw", "ew":
		for _, c := range candidates {
			lc := strings.ToLower(c)
			lv := strings.ToLower(n.value)
			switch n.op {
			case "co":
				if strings.Contains(lc, lv) {
					return true
				}
			case "sw":
				if strings.HasPrefix(lc, lv) {
					return true
				}
			case "ew":
				if strings.HasSuffix(lc, lv) {
					return true
				}
			}
		}
	}
	return false
}

// sortableAttrs 列出可排序的 SCIM Core 属性（与 Schema 声明保持一致）。
var sortableAttrs = map[string]bool{
	"id": true, "externalid": true, "username": true, "displayname": true, "nickname": true,
	"active": true, "profileurl": true, "title": true, "usertype": true,
	"preferredlanguage": true, "locale": true, "timezone": true,
	"name.formatted": true, "name.familyname": true, "name.givenname": true, "name.middlename": true,
	"emails.value": true, "phonenumbers.value": true, "groups.value": true,
	"members.value": true,
	"meta.created":  true, "meta.lastmodified": true, "meta.version": true,
}

// sortResources 在投影前对资源排序，避免属性裁剪后丢失排序字段。
// sortBy 使用与 filter 相同的属性路径；id 作为稳定 tie-break 保证分页确定性。
func sortResources(resources []any, sortBy, sortOrder string) ([]any, error) {
	sortBy = strings.TrimSpace(sortBy)
	if sortBy == "" {
		return resources, nil
	}
	order := strings.ToLower(strings.TrimSpace(sortOrder))
	if order == "" {
		order = "asc"
	}
	if order != "asc" && order != "desc" {
		return nil, fmt.Errorf("invalid sortOrder %q", sortOrder)
	}
	key := normalizeAttr(sortBy)
	if !sortableAttrs[key] {
		return nil, fmt.Errorf("unsupported sortBy %q", sortBy)
	}
	sort.SliceStable(resources, func(i, j int) bool {
		a := firstCandidate(filterValues(resources[i])[key])
		b := firstCandidate(filterValues(resources[j])[key])
		cmp := compareSCIMValues(a, b)
		if cmp == 0 {
			cmp = strings.Compare(firstCandidate(filterValues(resources[i])["id"]), firstCandidate(filterValues(resources[j])["id"]))
		}
		if order == "desc" {
			return cmp > 0
		}
		return cmp < 0
	})
	return resources, nil
}

func firstCandidate(values []string) string {
	if len(values) > 0 {
		return values[0]
	}
	return ""
}

func compareSCIMValues(a, b string) int {
	if aNum, err := strconv.ParseFloat(a, 64); err == nil {
		if bNum, err2 := strconv.ParseFloat(b, 64); err2 == nil {
			switch {
			case aNum < bNum:
				return -1
			case aNum > bNum:
				return 1
			default:
				return 0
			}
		}
	}
	if aBool, err := strconv.ParseBool(a); err == nil {
		if bBool, err2 := strconv.ParseBool(b); err2 == nil {
			switch {
			case !aBool && bBool:
				return -1
			case aBool && !bBool:
				return 1
			default:
				return 0
			}
		}
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

// selectResources 执行 filter、sort 与 attributes/excludedAttributes 投影。
func selectResources(resources []any, filter string, attributes, excluded []string, sortBy, sortOrder string) ([]any, error) {
	node, err := parseFilter(filter)
	if err != nil {
		return nil, err
	}
	matched := make([]any, 0, len(resources))
	for _, resource := range resources {
		if node != nil && !node.match(filterValues(resource)) {
			continue
		}
		matched = append(matched, resource)
	}
	sorted, err := sortResources(matched, sortBy, sortOrder)
	if err != nil {
		return nil, err
	}
	projected := make([]any, 0, len(sorted))
	for _, resource := range sorted {
		projectedResource, err := projectResource(resource, attributes, excluded)
		if err != nil {
			return nil, err
		}
		projected = append(projected, projectedResource)
	}
	return projected, nil
}

// projectResource 实现 RFC 7644 §3.4.2.3 的属性投影；schemas/id/externalId/meta 始终返回。
func projectResource(resource any, attributes, excluded []string) (any, error) {
	if len(attributes) > 0 && len(excluded) > 0 {
		return nil, fmt.Errorf("attributes and excludedAttributes are mutually exclusive")
	}
	raw, err := json.Marshal(resource)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	always := map[string]bool{"schemas": true, "id": true, "externalId": true, "meta": true}
	if len(attributes) > 0 {
		filtered := map[string]any{}
		for key, value := range obj {
			if always[key] {
				filtered[key] = value
				continue
			}
			for _, attrSpec := range attributes {
				parts := strings.SplitN(strings.ToLower(attrSpec), ".", 2)
				if parts[0] != strings.ToLower(key) {
					continue
				}
				if len(parts) == 1 {
					filtered[key] = value
				} else if child, ok := value.(map[string]any); ok {
					if sub, found := child[parts[1]]; found {
						kept, _ := filtered[key].(map[string]any)
						if kept == nil {
							kept = map[string]any{}
						}
						kept[parts[1]] = sub
						filtered[key] = kept
					}
				}
			}
		}
		obj = filtered
	}
	for _, spec := range excluded {
		key := strings.ToLower(strings.SplitN(spec, ".", 2)[0])
		if always[key] {
			continue
		}
		delete(obj, key)
	}
	return obj, nil
}

func queryList(c *gin.Context, key string) []string {
	raw := strings.TrimSpace(c.Query(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// pagination 把 SCIM 的 1 基 startIndex 换算成统一 offset/limit 后交给
// service.ParsePagination；SCIM 协议要求 startIndex 从 1 开始。
func pagination(c *gin.Context) (int, int, error) {
	rawOffset := ""
	if raw := strings.TrimSpace(c.Query("startIndex")); raw != "" {
		start, err := strconv.Atoi(raw)
		if err != nil || start < 1 {
			return 0, 0, service.InvalidPagination("startIndex", "startIndex must be an integer >= 1")
		}
		rawOffset = strconv.Itoa(start - 1)
	}
	page, err := service.ParsePagination(rawOffset, c.Query("count"), service.PageDefaultSCIM, service.PageMax)
	if err != nil {
		return 0, 0, err
	}
	return page.Offset + 1, page.Limit, nil
}

func pageSlice(resources []any, start, count int) []any {
	if start > len(resources) {
		return []any{}
	}
	end := start - 1 + count
	if end > len(resources) {
		end = len(resources)
	}
	return resources[start-1 : end]
}
