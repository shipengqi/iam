package grpcserver

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

// ServerTLSConfig 根据文件构造 gRPC 服务端 TLS 配置。
// 三者全空返回 (nil, nil)，调用方据此退回内网明文；caFile 非空即要求客户端证书（mTLS）。
func ServerTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" && caFile == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("grpcserver: both TLS cert and key files are required")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("grpcserver: load TLS key pair: %w", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("grpcserver: read client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("grpcserver: client CA contains no certificates")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

// ServerCredentials 把 TLS 配置转成 gRPC 传输凭据；未配置时保持原有 insecure 行为。
// 环境变量：AUTH_GRPC_TLS_CERT_FILE / AUTH_GRPC_TLS_KEY_FILE / AUTH_GRPC_TLS_CLIENT_CA_FILE
// （服务端 caFile 校验客户端证书，与 admin 侧校验服务端证书的 AUTH_GRPC_TLS_CA_FILE 区分）。
func ServerCredentials(certFile, keyFile, caFile string) (credentials.TransportCredentials, error) {
	cfg, err := ServerTLSConfig(certFile, keyFile, caFile)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return insecure.NewCredentials(), nil
	}
	return credentials.NewTLS(cfg), nil
}
