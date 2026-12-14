// Package configwire 拥有管理面两份严格 JSON 契约：一次全量策略替换与一份
// 品牌草稿。HTTP adapter 只把请求字节交给这里，不自己列举字段、不自己拼错误。
// 两份契约共享同一套声明式校验机制和 response.Invalid 的统一错误形状。
package configwire

import (
	"bytes"
	"encoding/json"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Field 声明 wire 上的一个字段。
// Required=false 表示可省略（缺省语义由领域模块的默认值拥有）；
// Children 非空时该字段必须是对象并递归应用子字段契约；
// Validate 在字段存在且非 null 时运行，承载类型、长度、取值等规则。
type Field struct {
	Name     string
	Required bool
	Children []Field
	Validate Validator
}

// Validator 校验一个原始字段值；失败时返回统一错误形状。
type Validator func(path string, value json.RawMessage) error

// ReadBody 把请求字节交给契约解码器。空体与读失败也走统一错误形状。
func ReadBody(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(httpmiddleware.LimitBody(io.NopCloser(r)))
	if err != nil {
		if httpmiddleware.IsBodyTooLarge(err) {
			return nil, response.Invalid("body", "request body too large")
		}
		return nil, response.Invalid("body", "cannot read request body")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, response.Invalid("body", "request body is required")
	}
	return raw, nil
}

// Decode 按契约校验 raw，再解码到 dst。
// label 只出现在给管理员看的 reason 里，不改变错误形状。
func Decode(raw []byte, label string, fields []Field, dst any) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return response.Invalid("body", "must be a JSON object")
	}
	if err := checkFields(object, fields, "", label); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return response.Invalid("body", err.Error())
	}
	return nil
}

func checkFields(object map[string]json.RawMessage, fields []Field, prefix, label string) error {
	allowed := make(map[string]Field, len(fields))
	for _, field := range fields {
		allowed[field.Name] = field
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, ok := allowed[key]; !ok {
			return response.Invalid(joinPath(prefix, key), "unknown "+label+" field")
		}
	}
	for _, field := range fields {
		path := joinPath(prefix, field.Name)
		value, ok := object[field.Name]
		if !ok || isNull(value) {
			if field.Required {
				return response.Invalid(path, label+" requires "+path)
			}
			continue
		}
		if field.Validate != nil {
			if err := field.Validate(path, value); err != nil {
				return err
			}
		}
		if len(field.Children) == 0 {
			continue
		}
		var child map[string]json.RawMessage
		if err := json.Unmarshal(value, &child); err != nil || child == nil {
			return response.Invalid(path, "must be a JSON object")
		}
		if err := checkFields(child, field.Children, path, label); err != nil {
			return err
		}
	}
	return nil
}

func joinPath(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

func isNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

// -- 声明式校验原语 ---------------------------------------------------------

func boolean(path string, raw json.RawMessage) error {
	var out bool
	if err := json.Unmarshal(raw, &out); err != nil {
		return response.Invalid(path, "must be a boolean")
	}
	return nil
}

func integer(path string, raw json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return response.Invalid(path, "must be an integer")
	}
	number, ok := out.(json.Number)
	if !ok {
		return response.Invalid(path, "must be an integer")
	}
	if _, err := strconv.ParseInt(number.String(), 10, 64); err != nil {
		return response.Invalid(path, "must be an integer")
	}
	return nil
}

// text 的 max<=0 表示只校验类型；长度规则由契约显式给出。
func text(max int) Validator {
	return func(path string, raw json.RawMessage) error {
		var out string
		if err := json.Unmarshal(raw, &out); err != nil {
			return response.Invalid(path, "must be a string")
		}
		if max > 0 && len([]rune(out)) > max {
			return response.Invalid(path, "must be at most "+strconv.Itoa(max)+" characters")
		}
		return nil
	}
}

func textList(maxItems, maxItemLen int) Validator {
	return func(path string, raw json.RawMessage) error {
		var list []json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil || list == nil {
			return response.Invalid(path, "must be an array")
		}
		if maxItems > 0 && len(list) > maxItems {
			return response.Invalid(path, "must have at most "+strconv.Itoa(maxItems)+" items")
		}
		for _, item := range list {
			if err := text(maxItemLen)(path, item); err != nil {
				return err
			}
		}
		return nil
	}
}

func boolMap(maxKeys int) Validator {
	return func(path string, raw json.RawMessage) error {
		var values map[string]json.RawMessage
		if err := json.Unmarshal(raw, &values); err != nil || values == nil {
			return response.Invalid(path, "must be an object")
		}
		if maxKeys > 0 && len(values) > maxKeys {
			return response.Invalid(path, "must have at most "+strconv.Itoa(maxKeys)+" keys")
		}
		for key, value := range values {
			if strings.TrimSpace(key) == "" {
				return response.Invalid(path, "keys must be non-empty")
			}
			if err := boolean(path+"."+key, value); err != nil {
				return err
			}
		}
		return nil
	}
}

func textMap(maxKeys, maxKeyLen, maxValueLen int) Validator {
	return func(path string, raw json.RawMessage) error {
		var values map[string]json.RawMessage
		if err := json.Unmarshal(raw, &values); err != nil || values == nil {
			return response.Invalid(path, "must be an object")
		}
		if maxKeys > 0 && len(values) > maxKeys {
			return response.Invalid(path, "must have at most "+strconv.Itoa(maxKeys)+" keys")
		}
		for key, value := range values {
			if strings.TrimSpace(key) == "" {
				return response.Invalid(path, "keys must be non-empty")
			}
			if maxKeyLen > 0 && len([]rune(key)) > maxKeyLen {
				return response.Invalid(path+"."+key, "key is too long")
			}
			if err := text(maxValueLen)(path+"."+key, value); err != nil {
				return err
			}
		}
		return nil
	}
}
