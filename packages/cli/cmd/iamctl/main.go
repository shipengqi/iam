// Command iamctl 是 IAM 管理命令行工具。
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var (
	serverURL string
	tenantID  string
	token     string
)

var version = "dev"

func main() {
	root := &cobra.Command{
		Use:           "iamctl",
		Short:         "IAM management CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&serverURL, "server", "http://localhost:8081", "admin-apiserver URL")
	root.PersistentFlags().StringVar(&tenantID, "tenant", "", "tenant ID (for org/user commands)")
	root.PersistentFlags().StringVar(&token, "token", "", "Bearer token for admin API (defaults to IAM_TOKEN)")

	root.AddCommand(tenantCmd(), orgCmd(), userCmd(), versionCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("iamctl %s\n", version)
		},
	}
}

// bearerToken 解析调用凭据：显式 --token 优先，其次 IAM_TOKEN 环境变量。
// 两边都去除首尾空白，避免把换行/空格拼进 Authorization 头。
func bearerToken() string {
	if t := strings.TrimSpace(token); t != "" {
		return t
	}
	return strings.TrimSpace(os.Getenv("IAM_TOKEN"))
}

// apiCall 发送 HTTP 请求并打印格式化响应。
func apiCall(method, path string, body any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	url := strings.TrimSuffix(serverURL, "/") + path
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tenantID != "" {
		req.Header.Set("X-Tenant-ID", tenantID)
	}
	// admin-apiserver 无条件挂 WithAuth：没有 Bearer 一律 401。
	if t := bearerToken(); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var pretty any
	if json.Unmarshal(data, &pretty) == nil {
		out, _ := json.MarshalIndent(pretty, "", "  ")
		fmt.Println(string(out))
	} else {
		fmt.Print(string(data))
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
