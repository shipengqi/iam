package scim

import (
	"context"
)

// scanBatch 是数据源分批读取的步长，不是结果上限：Source.All 会一直读到
// 底层集合耗尽，使 totalResults 不受任何扫描前缀限制。
const scanBatch = 200

// Criteria 是一次 SCIM 集合查询的完整意图。HTTP 层负责把查询串解析为合法值
// （1 基 startIndex、1..maxResults 的 count），module 内不再处理字符串参数。
type Criteria struct {
	Filter             string
	Attributes         []string
	ExcludedAttributes []string
	SortBy             string
	SortOrder          string
	StartIndex         int
	Count              int
}

// Page 是一页投影后的资源与过滤后的真实总数。
type Page struct {
	Resources    []any
	TotalResults int
	StartIndex   int
	ItemsPerPage int
}

// Lister 是 SCIM 读路径唯一的查询接口。filter AST、排序、投影与分页都藏在
// 它后面；调用方只提交意图、消费结果页。
type Lister interface {
	List(ctx context.Context, criteria Criteria) (Page, error)
}

// Source 是查询 module 的数据源 seam。adapter 在此提供过滤前的全集资源，
// 把"扫描 + 关联加载"与"查询语义"隔开。
type Source interface {
	All(ctx context.Context) ([]any, error)
}

// InvalidCriteria 表示查询意图本身非法，handler 映射为 SCIM 400。
type InvalidCriteria struct {
	ScimType string
	Message  string
}

func (e *InvalidCriteria) Error() string { return e.Message }

type queryLister struct {
	source       Source
	projectCount *int
}

// NewLister 用给定数据源构造查询 module。
func NewLister(source Source) Lister {
	return &queryLister{source: source}
}

func (l *queryLister) List(ctx context.Context, criteria Criteria) (Page, error) {
	// 前置校验：在任何扫描与 N+1 加载之前拒绝非法意图。
	node, err := parseFilter(criteria.Filter)
	if err != nil {
		return Page{}, invalidCriteria(err.Error())
	}
	if len(criteria.Attributes) > 0 && len(criteria.ExcludedAttributes) > 0 {
		return Page{}, invalidCriteria("attributes and excludedAttributes are mutually exclusive")
	}
	if _, _, err := validateSort(criteria.SortBy, criteria.SortOrder); err != nil {
		return Page{}, invalidCriteria(err.Error())
	}
	if criteria.StartIndex < 1 {
		criteria.StartIndex = 1
	}
	if criteria.Count < 1 {
		criteria.Count = 1
	}

	all, err := l.source.All(ctx)
	if err != nil {
		return Page{}, err
	}
	matched := filterResources(all, node)
	sorted, err := sortResources(matched, criteria.SortBy, criteria.SortOrder)
	if err != nil {
		return Page{}, invalidCriteria(err.Error())
	}
	// 先切片再投影：请求一页只需要裁剪这一页的属性，不能为全集做 N 次 JSON
	// 序列化与 map 构造（ADMIN-13）。
	pageResources := slicePage(sorted, criteria.StartIndex, criteria.Count)
	projected := make([]any, 0, len(pageResources))
	for _, resource := range pageResources {
		if l.projectCount != nil {
			*l.projectCount++
		}
		item, err := projectResource(resource, criteria.Attributes, criteria.ExcludedAttributes)
		if err != nil {
			return Page{}, invalidCriteria(err.Error())
		}
		projected = append(projected, item)
	}
	return Page{
		Resources:    projected,
		TotalResults: len(matched),
		StartIndex:   criteria.StartIndex,
		ItemsPerPage: criteria.Count,
	}, nil
}

func invalidCriteria(message string) error {
	return &InvalidCriteria{ScimType: "invalidFilter", Message: message}
}

// filterResources 在 module 内完成内存过滤。SCIM filter 的部分属性来自关联
// 加载（groups.*/members.*）与扩展表（externalId），且多值属性的大小写不敏感
// eq/ne/co/sw/ew 语义无法无损下推到现有仓储，因此过滤刻意留在 module 内。
func filterResources(resources []any, node *filterNode) []any {
	if node == nil {
		return resources
	}
	matched := make([]any, 0, len(resources))
	for _, resource := range resources {
		if node.match(filterValues(resource)) {
			matched = append(matched, resource)
		}
	}
	return matched
}

// slicePage 把 1 基 startIndex 与 count 应用到已排序、已投影的全集。
func slicePage(resources []any, start, count int) []any {
	if start > len(resources) {
		return []any{}
	}
	end := start - 1 + count
	if end > len(resources) {
		end = len(resources)
	}
	return resources[start-1 : end]
}
