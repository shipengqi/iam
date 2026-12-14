package scim

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// scimError 输出 RFC 7644 §3.12 标准错误体。
func scimError(c *gin.Context, status int, scimType, detail string) {
	body := gin.H{
		"schemas": []string{errorSchema},
		"status":  strconv.Itoa(status),
		"detail":  detail,
	}
	if scimType != "" {
		body["scimType"] = scimType
	}
	c.Header("Content-Type", "application/scim+json")
	c.JSON(status, body)
}

func apiError(c *gin.Context, err error) {
	var apiErr *response.APIError
	switch {
	case errors.Is(err, repository.ErrNotFound):
		scimError(c, http.StatusNotFound, "noTarget", "resource not found")
	case errors.Is(err, repository.ErrDuplicateCode):
		scimError(c, http.StatusConflict, "uniqueness", "resource already exists")
	case errors.As(err, &apiErr):
		scimType := ""
		switch apiErr.Code {
		case response.CodeValidation:
			scimType = "invalidValue"
		case response.CodeNotFound:
			scimType = "noTarget"
		case response.CodeConflict, response.CodeOrgHasChildren, response.CodeOrgHasUsers:
			scimType = "uniqueness"
		case response.CodeForbidden:
			scimType = "mutability"
		}
		scimError(c, apiErr.HTTPStatus, scimType, apiErr.Message)
	default:
		scimError(c, http.StatusInternalServerError, "", "internal error")
	}
}

func decode(c *gin.Context, dst any) bool {
	if err := json.NewDecoder(httpmiddleware.LimitBody(c.Request.Body)).Decode(dst); err != nil {
		if httpmiddleware.IsBodyTooLarge(err) {
			scimError(c, http.StatusBadRequest, "invalidSyntax", "request body too large")
			return false
		}
		scimError(c, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
		return false
	}
	return true
}

func writeResource(c *gin.Context, status int, resource any, version int64) {
	c.Header("Content-Type", "application/scim+json")
	if version > 0 {
		c.Header("ETag", etag(version))
	}
	c.JSON(status, resource)
}

func writeList(c *gin.Context, resources any, total, start, count int) {
	c.Header("Content-Type", "application/scim+json")
	c.JSON(http.StatusOK, gin.H{
		"schemas": []string{listSchema}, "totalResults": total,
		"startIndex": start, "itemsPerPage": count, "Resources": resources,
	})
}

func etag(version int64) string {
	if version < 1 {
		version = 1
	}
	return strconv.Quote(strconv.FormatInt(version, 10))
}

// checkIfMatch 在写操作前校验 If-Match（支持 * 与弱 ETag）。
func checkIfMatch(c *gin.Context, current int64) bool {
	header := strings.TrimSpace(c.GetHeader("If-Match"))
	if header == "" {
		return true
	}
	want := etag(current)
	for _, part := range strings.Split(header, ",") {
		candidate := strings.TrimSpace(part)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == want {
			return true
		}
	}
	scimError(c, http.StatusPreconditionFailed, "invalidVers", "resource version mismatch")
	return false
}

// checkIfNoneMatch 实现单资源条件 GET；命中时返回 304（RFC 7644 §3.4.2）。
func checkIfNoneMatch(c *gin.Context, current int64) bool {
	header := strings.TrimSpace(c.GetHeader("If-None-Match"))
	if header == "" {
		return false
	}
	want := etag(current)
	for _, part := range strings.Split(header, ",") {
		candidate := strings.TrimSpace(part)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == want {
			return true
		}
	}
	return false
}

func notModified(c *gin.Context, version int64) {
	c.Header("ETag", etag(version))
	c.Status(http.StatusNotModified)
}
