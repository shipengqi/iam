package scim

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
)

func (r *Router) serviceProviderConfig(c *gin.Context) {
	c.Header("Content-Type", "application/scim+json")
	c.JSON(http.StatusOK, gin.H{
		"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri": "https://datatracker.ietf.org/doc/html/rfc7644",
		"patch":            gin.H{"supported": true},
		"bulk":             gin.H{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           gin.H{"supported": true, "maxResults": service.PageMax},
		"changePassword":   gin.H{"supported": true},
		"sort":             gin.H{"supported": true},
		"etag":             gin.H{"supported": true},
		"authenticationSchemes": []gin.H{{
			"type": "oauthbearertoken", "name": "OAuth Bearer Token",
			"description": "Tenant SCIM token", "specUri": "https://datatracker.ietf.org/doc/html/rfc6750",
			"primary": true,
		}},
	})
}

func (r *Router) resourceTypes(c *gin.Context) {
	c.Header("Content-Type", "application/scim+json")
	c.JSON(http.StatusOK, gin.H{
		"schemas":      []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
		"totalResults": 2, "startIndex": 1, "itemsPerPage": 2,
		"Resources": []gin.H{
			{"id": "User", "name": "User", "endpoint": "/Users", "schema": userSchema,
				"description": "SCIM User", "meta": gin.H{"resourceType": "ResourceType", "location": "/scim/v2/ResourceTypes/User"}},
			{"id": "Group", "name": "Group", "endpoint": "/Groups", "schema": groupSchema,
				"description": "SCIM Group", "meta": gin.H{"resourceType": "ResourceType", "location": "/scim/v2/ResourceTypes/Group"}},
		},
	})
}

func attr(name, typ string, multi, required bool) gin.H {
	return gin.H{
		"name": name, "type": typ, "multiValued": multi, "required": required,
		"caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none",
	}
}

func readOnlyAttr(name, typ string, multi bool) gin.H {
	a := attr(name, typ, multi, false)
	a["mutability"] = "readOnly"
	return a
}

func (r *Router) schemas(c *gin.Context) {
	c.Header("Content-Type", "application/scim+json")
	c.JSON(http.StatusOK, gin.H{
		"schemas":      []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"},
		"totalResults": 2, "startIndex": 1, "itemsPerPage": 2,
		"Resources": []gin.H{
			{
				"id": userSchema, "name": "User", "description": "User Account",
				"attributes": []gin.H{
					withSubAttrs(attr("userName", "string", false, true), []gin.H{}),
					withSubAttrs(attr("name", "complex", false, false), []gin.H{
						attr("formatted", "string", false, false), attr("familyName", "string", false, false),
						attr("givenName", "string", false, false), attr("middleName", "string", false, false),
						attr("honorificPrefix", "string", false, false), attr("honorificSuffix", "string", false, false),
					}),
					attr("displayName", "string", false, false),
					attr("nickName", "string", false, false),
					attr("profileUrl", "string", false, false),
					attr("title", "string", false, false),
					attr("userType", "string", false, false),
					attr("preferredLanguage", "string", false, false),
					attr("locale", "string", false, false),
					attr("timezone", "string", false, false),
					attr("active", "boolean", false, false),
					passwordAttr(),
					withSubAttrs(attr("emails", "complex", true, false), []gin.H{
						attr("value", "string", false, false), attr("display", "string", false, false),
						attr("type", "string", false, false), attr("primary", "boolean", false, false),
					}),
					withSubAttrs(attr("phoneNumbers", "complex", true, false), []gin.H{
						attr("value", "string", false, false), attr("display", "string", false, false),
						attr("type", "string", false, false), attr("primary", "boolean", false, false),
					}),
					readOnlyAttr("groups", "complex", true),
					readOnlyAttr("meta", "complex", false),
					readOnlyAttr("id", "string", false),
					attr("externalId", "string", false, false),
					readOnlyAttr("schemas", "string", true),
				},
			},
			{
				"id": groupSchema, "name": "Group", "description": "Group",
				"attributes": []gin.H{
					attr("displayName", "string", false, true),
					withSubAttrs(attr("members", "complex", true, false), []gin.H{
						attr("value", "string", false, false), attr("$ref", "reference", false, false),
						attr("type", "string", false, false), attr("display", "string", false, false),
					}),
					readOnlyAttr("meta", "complex", false),
					readOnlyAttr("id", "string", false),
					attr("externalId", "string", false, false),
					readOnlyAttr("schemas", "string", true),
				},
			},
		},
	})
}

func withSubAttrs(a gin.H, sub []gin.H) gin.H {
	if len(sub) > 0 {
		a["subAttributes"] = sub
	}
	return a
}

func passwordAttr() gin.H {
	a := attr("password", "string", false, false)
	a["returned"] = "never"
	return a
}
