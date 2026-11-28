package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

// ClientCredentials 构造管理面访问 auth-service 的 gRPC 凭据。
// 全部为空时退回内网明文；启用 TLS 必须提供 CA 文件，cert/key 成对提供即为 mTLS。
func ClientCredentials(certFile, keyFile, caFile, serverName string) (credentials.TransportCredentials, error) {
	if certFile == "" && keyFile == "" && caFile == "" {
		return insecure.NewCredentials(), nil
	}
	if caFile == "" {
		return nil, errors.New("auth: ADMIN_AUTH_GRPC_TLS_CA_FILE is required when TLS is enabled")
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("auth: read TLS CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("auth: TLS CA contains no certificates")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: serverName}
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("auth: TLS cert and key files must be provided together")
	}
	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("auth: load TLS key pair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return credentials.NewTLS(cfg), nil
}
