package admincontract

import (
	"fmt"
	"regexp"
	"strings"
)

// 权限坐标是策略语义的一部分：permissions.code 的结构与 action 必须稳定。
// 这里只校验“形状”，不根据 route ID 推导坐标；改名不得悄悄改变授权对象。
var (
	permissionCodePattern = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*:[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)
	routeIDPattern        = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]*$`)
	intentIDPattern       = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
)

var allowedActions = map[string]bool{
	"create": true,
	"read":   true,
	"update": true,
	"delete": true,
	"logout": true,
	"verify": true,
}

// Validate 校验声明本身的形状。任何新增路由拼错坐标、漏声明或 ID 漂移，
// 都在 init 期失败，而不是等到请求进来才发现策略对象不存在。
func Validate() error {
	ids := make(map[string]bool, len(Routes))
	endpoints := make(map[string]bool, len(Routes))
	for _, route := range Routes {
		if !routeIDPattern.MatchString(route.ID) {
			return fmt.Errorf("route %q: invalid ID shape", route.ID)
		}
		if ids[route.ID] {
			return fmt.Errorf("duplicate route ID %q", route.ID)
		}
		ids[route.ID] = true

		endpoint := string(route.Method) + " " + route.Path
		if endpoints[endpoint] {
			return fmt.Errorf("duplicate endpoint %q", endpoint)
		}
		endpoints[endpoint] = true
		if !strings.HasPrefix(route.Path, "/api/v1/") {
			return fmt.Errorf("route %s: path %q missing /api/v1 prefix", route.ID, route.Path)
		}
		switch route.Method {
		case MethodGet, MethodPost, MethodPut, MethodPatch, MethodDelete:
		default:
			return fmt.Errorf("route %s: unsupported method %q", route.ID, route.Method)
		}
		switch route.Scope {
		case ScopePlatform:
			if route.DataScope != DataScopePlatform {
				return fmt.Errorf("route %s: platform route must declare DataScopePlatform, got %q", route.ID, route.DataScope)
			}
		case ScopeTenant:
			switch route.DataScope {
			case DataScopeTenantOnly, DataScopeOrgScoped:
			default:
				return fmt.Errorf("route %s: tenant route must declare DataScopeTenantOnly or DataScopeOrgScoped, got %q", route.ID, route.DataScope)
			}
		default:
			return fmt.Errorf("route %s: unsupported scope %q", route.ID, route.Scope)
		}
		if err := validatePermission(route); err != nil {
			return err
		}
	}

	for _, intent := range Intents {
		if !intentIDPattern.MatchString(intent.ID) {
			return fmt.Errorf("intent %q: invalid ID shape", intent.ID)
		}
		for _, routeID := range intent.AllRouteIDs() {
			if !ids[routeID] {
				return fmt.Errorf("intent %s: route %q is not declared", intent.ID, routeID)
			}
		}
	}
	return nil
}

func validatePermission(route Route) error {
	code := route.Perm.Resource
	if !permissionCodePattern.MatchString(code) {
		return fmt.Errorf("route %s: permission code %q is not a semantic resource:action pair", route.ID, code)
	}
	if strings.TrimSpace(route.Perm.Action) != route.Perm.Action {
		return fmt.Errorf("route %s: permission action %q has surrounding whitespace", route.ID, route.Perm.Action)
	}
	if !allowedActions[route.Perm.Action] {
		return fmt.Errorf("route %s: permission action %q is not a declared semantic verb", route.ID, route.Perm.Action)
	}
	// code 的后缀就是语义动作；二者漂移意味着策略行与路由判定不再指向同一操作。
	_, verb, _ := strings.Cut(code, ":")
	if verb != route.Perm.Action {
		return fmt.Errorf("route %s: permission code %q disagrees with action %q", route.ID, code, route.Perm.Action)
	}
	return nil
}

func init() {
	if err := Validate(); err != nil {
		panic("admincontract: invalid declaration: " + err.Error())
	}
}
