module github.com/iam-platform/iam/packages/go/rbac

go 1.27

require (
	github.com/casbin/casbin/v2 v2.135.0
	github.com/iam-platform/iam/packages/go/domain v0.0.0
)

require (
	github.com/bmatcuk/doublestar/v4 v4.6.1 // indirect
	github.com/casbin/govaluate v1.3.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jinzhu/inflection v1.0.0 // indirect
	github.com/jinzhu/now v1.1.5 // indirect
	golang.org/x/text v0.20.0 // indirect
	gorm.io/gorm v1.31.2 // indirect
)

replace github.com/iam-platform/iam/packages/go/domain => ../domain
