package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/iam-platform/iam/packages/go/domain"
	"reflect"
	"strings"
)

// Policy PUT replaces a complete config. Presence follows the domain's JSON
// contract, and is enforced by this HTTP adapter rather than the stored model.
type tenantConfigInput struct{ domain.TenantConfig }

func (in *tenantConfigInput) UnmarshalJSON(data []byte) error {
	if err := requireConfigFields(data, reflect.TypeFor[domain.TenantConfig](), ""); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(&in.TenantConfig)
}

func requireConfigFields(data []byte, typ reflect.Type, prefix string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for field := range typ.Fields() {
		tag := strings.Split(field.Tag.Get("json"), ",")
		if len(tag) > 1 && tag[1] == "omitempty" {
			continue
		}
		name := tag[0]
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("full policy PUT requires %s%s", prefix, name)
		}
		if field.Type.Kind() == reflect.Struct {
			if err := requireConfigFields(value, field.Type, prefix+name+"."); err != nil {
				return err
			}
		}
	}
	return nil
}
