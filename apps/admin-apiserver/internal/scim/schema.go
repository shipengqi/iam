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

func scimResourceTypeList() []gin.H {
	return []gin.H{
		{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id": "User", "name": "User", "endpoint": "/Users", "schema": userSchema,
			"description": "SCIM User", "meta": gin.H{"resourceType": "ResourceType", "location": "/scim/v2/ResourceTypes/User"},
		},
		{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id": "Group", "name": "Group", "endpoint": "/Groups", "schema": groupSchema,
			"description": "SCIM Group", "meta": gin.H{"resourceType": "ResourceType", "location": "/scim/v2/ResourceTypes/Group"},
		},
	}
}

func (r *Router) resourceTypes(c *gin.Context) {
	items := scimResourceTypeList()
	writeList(c, items, len(items), 1, len(items))
}

func (r *Router) getResourceType(c *gin.Context) {
	id := c.Param("id")
	for _, item := range scimResourceTypeList() {
		if item["id"] == id {
			c.Header("Content-Type", "application/scim+json")
			c.JSON(http.StatusOK, item)
			return
		}
	}
	scimError(c, http.StatusNotFound, "noTarget", "resource type not found")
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

func scimSchemaList() []gin.H {
	return []gin.H{
		{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"},
			"id": userSchema, "name": "User", "description": "User Account",
			"meta": gin.H{"resourceType": "Schema", "location": "/scim/v2/Schemas/" + userSchema},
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
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"},
			"id": groupSchema, "name": "Group", "description": "Group",
			"meta": gin.H{"resourceType": "Schema", "location": "/scim/v2/Schemas/" + groupSchema},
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
	}
}

func (r *Router) schemas(c *gin.Context) {
	items := scimSchemaList()
	writeList(c, items, len(items), 1, len(items))
}

func (r *Router) getSchema(c *gin.Context) {
	id := c.Param("id")
	for _, item := range scimSchemaList() {
		if item["id"] == id {
			c.Header("Content-Type", "application/scim+json")
			c.JSON(http.StatusOK, item)
			return
		}
	}
	scimError(c, http.StatusNotFound, "noTarget", "schema not found")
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
