package main

import (
	"github.com/spf13/cobra"
)

func tenantCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "tenant", Short: "Manage tenants"}
	var code, name string
	create := &cobra.Command{
		Use:   "create",
		Short: "Create a tenant",
		RunE: func(cmd *cobra.Command, args []string) error {
			return apiCall("POST", "/api/v1/tenants", map[string]string{"code": code, "name": name})
		},
	}
	create.Flags().StringVar(&code, "code", "", "tenant code (required)")
	create.Flags().StringVar(&name, "name", "", "tenant name (required)")
	_ = create.MarkFlagRequired("code")
	_ = create.MarkFlagRequired("name")

	cmd.AddCommand(create,
		&cobra.Command{
			Use:   "list",
			Short: "List tenants",
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("GET", "/api/v1/tenants", nil)
			},
		},
		&cobra.Command{
			Use:   "get <id>",
			Short: "Get a tenant",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("GET", "/api/v1/tenants/"+args[0], nil)
			},
		},
		&cobra.Command{
			Use:   "config <id>",
			Short: "Get tenant config (SSO/password/login policies)",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("GET", "/api/v1/tenants/"+args[0]+"/config", nil)
			},
		},
		&cobra.Command{
			Use:   "delete <id>",
			Short: "Delete a tenant",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("DELETE", "/api/v1/tenants/"+args[0], nil)
			},
		},
	)
	return cmd
}

func orgCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "org", Short: "Manage organizations"}
	var name, code, parent, newParent string
	create := &cobra.Command{
		Use:   "create",
		Short: "Create an organization",
		RunE: func(cmd *cobra.Command, args []string) error {
			return apiCall("POST", "/api/v1/orgs", map[string]any{
				"name": name, "code": code, "parent_id": parent,
			})
		},
	}
	create.Flags().StringVar(&name, "name", "", "org name (required)")
	create.Flags().StringVar(&code, "code", "", "org code (required)")
	create.Flags().StringVar(&parent, "parent", "", "parent org ID")
	_ = create.MarkFlagRequired("name")
	_ = create.MarkFlagRequired("code")

	move := &cobra.Command{
		Use:   "move <id>",
		Short: "Move an organization",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return apiCall("PATCH", "/api/v1/orgs/"+args[0]+"/move", map[string]string{"parent_id": newParent})
		},
	}
	move.Flags().StringVar(&newParent, "parent", "", "new parent org ID (empty for root)")

	cmd.AddCommand(create, move,
		&cobra.Command{
			Use:   "list",
			Short: "List organizations",
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("GET", "/api/v1/orgs", nil)
			},
		},
		&cobra.Command{
			Use:   "tree <id>",
			Short: "List organization descendants",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("GET", "/api/v1/orgs/"+args[0]+"/descendants", nil)
			},
		},
	)
	return cmd
}

func userCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "user", Short: "Manage users"}
	var phone, email, password, displayName, status string
	create := &cobra.Command{
		Use:   "create",
		Short: "Create a user",
		RunE: func(cmd *cobra.Command, args []string) error {
			return apiCall("POST", "/api/v1/users", map[string]string{
				"phone": phone, "email": email, "password": password, "display_name": displayName,
			})
		},
	}
	create.Flags().StringVar(&phone, "phone", "", "phone number")
	create.Flags().StringVar(&email, "email", "", "email")
	create.Flags().StringVar(&password, "password", "", "password (required)")
	create.Flags().StringVar(&displayName, "name", "", "display name")
	_ = create.MarkFlagRequired("password")

	setStatus := &cobra.Command{
		Use:   "status <id>",
		Short: "Set user status (active/suspended)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return apiCall("PATCH", "/api/v1/users/"+args[0]+"/status", map[string]string{"status": status})
		},
	}
	setStatus.Flags().StringVar(&status, "value", "active", "status value")

	cmd.AddCommand(create, setStatus,
		&cobra.Command{
			Use:   "list",
			Short: "List users",
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("GET", "/api/v1/users", nil)
			},
		},
		&cobra.Command{
			Use:   "get <id>",
			Short: "Get a user",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("GET", "/api/v1/users/"+args[0], nil)
			},
		},
		&cobra.Command{
			Use:   "delete <id>",
			Short: "Delete a user",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("DELETE", "/api/v1/users/"+args[0], nil)
			},
		},
	)
	return cmd
}
