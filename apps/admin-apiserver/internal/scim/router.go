// Package scim 实现标准 SCIM 2.0 身份供应端点（RFC 7642/7643/7644）。
// SCIM 不是认证协议：本包使用租户级 Bearer Token 鉴权，与 /api/v1 的 gRPC 鉴权链路隔离。
package scim

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
)

const (
	userSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	groupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	listSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	errorSchema = "urn:ietf:params:scim:api:messages:2.0:Error"
	patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

// scimTokenTouchInterval 限制 last_used_at 的写频：SCIM 每个请求都要鉴权，
// 若每次同步 UPDATE 会把读路径放大成写路径；只有超过该间隔才刷新。
const scimTokenTouchInterval = time.Minute

type Router struct {
	engine      *gin.Engine
	users       *service.UserService
	userRepo    repository.UserRepository
	tokens      repository.SCIMTokenRepository
	groups      repository.SCIMGroupRepository
	userExts    repository.SCIMUserExtRepository
	userLister  Lister
	groupLister Lister
}

func NewRouter(users *service.UserService, userRepo repository.UserRepository, tokens repository.SCIMTokenRepository, groups repository.SCIMGroupRepository, userExts repository.SCIMUserExtRepository) *Router {
	gin.SetMode(gin.ReleaseMode)
	r := &Router{engine: gin.New(), users: users, userRepo: userRepo, tokens: tokens, groups: groups, userExts: userExts}
	if err := r.engine.SetTrustedProxies(httpmiddleware.MustTrustedProxiesFromEnv()); err != nil {
		panic("scim: configure trusted proxies: " + err.Error())
	}
	r.userLister = NewLister(&userSource{router: r})
	r.groupLister = NewLister(&groupSource{router: r})
	r.engine.Use(gin.Recovery(), r.authenticate())
	r.routes()
	return r
}

// criteriaFromRequest 把 SCIM 查询串解析为已校验的 Criteria：HTTP 细节留在此处，
// 查询 module 只消费值对象。startIndex 为 1 基，换算成 offset 后复用统一分页规则。
func criteriaFromRequest(c *gin.Context) (Criteria, error) {
	rawOffset := ""
	if raw := strings.TrimSpace(c.Query("startIndex")); raw != "" {
		start, err := strconv.Atoi(raw)
		if err != nil || start < 1 {
			return Criteria{}, service.InvalidPagination("startIndex", "startIndex must be an integer >= 1")
		}
		rawOffset = strconv.Itoa(start - 1)
	}
	page, err := service.ParsePagination(rawOffset, c.Query("count"), service.PageDefaultSCIM, service.PageMax)
	if err != nil {
		return Criteria{}, err
	}
	return Criteria{
		Filter:             c.Query("filter"),
		Attributes:         queryList(c, "attributes"),
		ExcludedAttributes: queryList(c, "excludedAttributes"),
		SortBy:             c.Query("sortBy"),
		SortOrder:          c.Query("sortOrder"),
		StartIndex:         page.Offset + 1,
		Count:              page.Limit,
	}, nil
}

func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.engine.ServeHTTP(w, req) }

// authenticate 从 Bearer Token 哈希解析租户；这是 SCIM 租户的唯一来源。
func (r *Router) authenticate() gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			scimError(c, http.StatusUnauthorized, "", "Bearer token required")
			c.Abort()
			return
		}
		token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if token == "" {
			scimError(c, http.StatusUnauthorized, "", "Bearer token required")
			c.Abort()
			return
		}
		sum := sha256.Sum256([]byte(token))
		record, err := r.tokens.GetByHash(c.Request.Context(), hex.EncodeToString(sum[:]))
		if err != nil {
			scimError(c, http.StatusUnauthorized, "", "invalid token")
			c.Abort()
			return
		}
		ctx := domain.WithTenant(c.Request.Context(), record.TenantID)
		if record.UserID != nil && *record.UserID != "" {
			ctx = domain.WithUser(ctx, *record.UserID)
		}
		c.Request = c.Request.WithContext(ctx)
		now := time.Now().UTC()
		if record.LastUsedAt == nil || now.Sub(*record.LastUsedAt) >= scimTokenTouchInterval {
			_ = r.tokens.Touch(ctx, record.ID)
		}
		c.Next()
	}
}

func (r *Router) routes() {
	base := "/scim/v2"
	r.engine.GET(base+"/ServiceProviderConfig", r.serviceProviderConfig)
	r.engine.GET(base+"/ResourceTypes", r.resourceTypes)
	r.engine.GET(base+"/ResourceTypes/:id", r.getResourceType)
	r.engine.GET(base+"/Schemas", r.schemas)
	r.engine.GET(base+"/Schemas/:id", r.getSchema)
	r.engine.GET(base+"/Users", r.listUsers)
	r.engine.POST(base+"/Users", r.createUser)
	r.engine.GET(base+"/Users/:id", r.getUser)
	r.engine.PUT(base+"/Users/:id", r.putUser)
	r.engine.PATCH(base+"/Users/:id", r.patchUser)
	r.engine.DELETE(base+"/Users/:id", r.deleteUser)
	r.engine.GET(base+"/Groups", r.listGroups)
	r.engine.POST(base+"/Groups", r.createGroup)
	r.engine.GET(base+"/Groups/:id", r.getGroup)
	r.engine.PUT(base+"/Groups/:id", r.putGroup)
	r.engine.PATCH(base+"/Groups/:id", r.patchGroup)
	r.engine.DELETE(base+"/Groups/:id", r.deleteGroup)
	// Token 绑定用户主体时 /Me 返回该用户；未绑定时保持 404 noTarget。
	r.engine.GET(base+"/Me", r.getMe)
	r.engine.POST(base+"/Bulk", func(c *gin.Context) {
		scimError(c, http.StatusNotImplemented, "", "bulk operations are not supported")
	})
}

type meta struct {
	ResourceType string `json:"resourceType"`
	Location     string `json:"location,omitempty"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Version      string `json:"version,omitempty"`
}

func newMeta(resourceType, id string, created, updated time.Time, version int64) meta {
	return meta{
		ResourceType: resourceType,
		Location:     "/scim/v2/" + resourceType + "s/" + id,
		Created:      scimTime(created),
		LastModified: scimTime(updated),
		Version:      etag(version),
	}
}

func scimTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

type name struct {
	Formatted       string `json:"formatted,omitempty"`
	FamilyName      string `json:"familyName,omitempty"`
	GivenName       string `json:"givenName,omitempty"`
	MiddleName      string `json:"middleName,omitempty"`
	HonorificPrefix string `json:"honorificPrefix,omitempty"`
	HonorificSuffix string `json:"honorificSuffix,omitempty"`
}

type valueItem struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type memberItem struct {
	Value   string `json:"value"`
	Ref     string `json:"$ref,omitempty"`
	Type    string `json:"type,omitempty"`
	Display string `json:"display,omitempty"`
}

type scimUser struct {
	Schemas           []string     `json:"schemas"`
	ID                string       `json:"id"`
	ExternalID        string       `json:"externalId,omitempty"`
	UserName          string       `json:"userName"`
	Name              *name        `json:"name,omitempty"`
	DisplayName       string       `json:"displayName,omitempty"`
	NickName          string       `json:"nickName,omitempty"`
	ProfileURL        string       `json:"profileUrl,omitempty"`
	Title             string       `json:"title,omitempty"`
	UserType          string       `json:"userType,omitempty"`
	PreferredLanguage string       `json:"preferredLanguage,omitempty"`
	Locale            string       `json:"locale,omitempty"`
	Timezone          string       `json:"timezone,omitempty"`
	Emails            []valueItem  `json:"emails,omitempty"`
	PhoneNumbers      []valueItem  `json:"phoneNumbers,omitempty"`
	Groups            []memberItem `json:"groups,omitempty"`
	Active            bool         `json:"active"`
	Meta              meta         `json:"meta"`
	Password          string       `json:"password,omitempty"`
}

type scimGroup struct {
	Schemas     []string     `json:"schemas"`
	ID          string       `json:"id"`
	ExternalID  string       `json:"externalId,omitempty"`
	DisplayName string       `json:"displayName"`
	Members     []memberItem `json:"members,omitempty"`
	Meta        meta         `json:"meta"`
}

func firstValue(items []valueItem) string {
	if len(items) > 0 {
		return strings.TrimSpace(items[0].Value)
	}
	return ""
}

// extractValue 从 PATCH value（字符串、对象或对象数组）中取出 value 字段。
func extractValue(raw any, key string) string {
	switch value := raw.(type) {
	case string:
		return value
	case map[string]any:
		if v, ok := value[key].(string); ok {
			return v
		}
	case []any:
		if len(value) > 0 {
			return extractValue(value[0], key)
		}
	}
	return ""
}
