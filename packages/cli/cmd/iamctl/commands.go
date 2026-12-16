package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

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
				return apiCall("GET", "/api/v1/tenants/"+url.PathEscape(args[0]), nil)
			},
		},
		&cobra.Command{
			Use:   "config <id>",
			Short: "Get tenant config (SSO/password/login policies)",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("GET", "/api/v1/tenants/"+url.PathEscape(args[0])+"/config", nil)
			},
		},
		&cobra.Command{
			Use:   "delete <id>",
			Short: "Delete a tenant",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("DELETE", "/api/v1/tenants/"+url.PathEscape(args[0]), nil)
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
			return apiCall("PATCH", "/api/v1/orgs/"+url.PathEscape(args[0])+"/move", map[string]string{"parent_id": newParent})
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
				return apiCall("GET", "/api/v1/orgs/"+url.PathEscape(args[0])+"/descendants", nil)
			},
		},
	)
	return cmd
}

func userCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "user", Short: "Manage users"}
	var phone, email, displayName, status string
	var passwordStdin bool
	create := &cobra.Command{
		Use:   "create",
		Short: "Create a user",
		RunE: func(cmd *cobra.Command, args []string) error {
			password, err := resolveUserPassword(cmd, passwordStdin)
			if err != nil {
				return err
			}
			return apiCall("POST", "/api/v1/users", map[string]string{
				"phone": phone, "email": email, "password": password, "display_name": displayName,
			})
		},
	}
	create.Flags().StringVar(&phone, "phone", "", "phone number")
	create.Flags().StringVar(&email, "email", "", "email")
	create.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read password from stdin")
	create.Flags().StringVar(&displayName, "name", "", "display name")

	setStatus := &cobra.Command{
		Use:   "status <id>",
		Short: "Set user status (active/suspended)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return apiCall("PATCH", "/api/v1/users/"+url.PathEscape(args[0])+"/status", map[string]string{"status": status})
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
				return apiCall("GET", "/api/v1/users/"+url.PathEscape(args[0]), nil)
			},
		},
		&cobra.Command{
			Use:   "delete <id>",
			Short: "Delete a user",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return apiCall("DELETE", "/api/v1/users/"+url.PathEscape(args[0]), nil)
			},
		},
	)
	return cmd
}

// passwordEnv is the environment variable carrying the new user's password.
// Command-line flags are avoided because argv is visible to other processes.
const passwordEnv = "IAM_USER_PASSWORD"

// resolveUserPassword resolves a password without accepting it as a CLI flag:
// explicit --password-stdin first, then IAM_USER_PASSWORD, then an interactive
// terminal prompt. Non-interactive stdin without --password-stdin is an error
// so scripts fail loudly instead of hanging.
func resolveUserPassword(cmd *cobra.Command, fromStdin bool) (string, error) {
	if fromStdin {
		password, err := readPasswordLine(cmd.InOrStdin())
		if err != nil {
			return "", err
		}
		if password == "" {
			return "", errors.New("password read from stdin is empty")
		}
		return password, nil
	}
	if password := os.Getenv(passwordEnv); password != "" {
		return password, nil
	}
	if in, ok := cmd.InOrStdin().(*os.File); ok {
		if info, err := in.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			fmt.Fprint(cmd.ErrOrStderr(), "Password: ")
			password, err := readPasswordLine(in)
			if err != nil {
				return "", err
			}
			if password == "" {
				return "", errors.New("password is empty")
			}
			return password, nil
		}
	}
	return "", fmt.Errorf("password required: pass --password-stdin or set %s", passwordEnv)
}

// readPasswordLine reads one line from r, stripping only the trailing line
// ending so leading/trailing spaces remain part of the password.
func readPasswordLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
