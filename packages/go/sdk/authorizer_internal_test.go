package sdk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestKeyPair(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "iam-sdk-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// CORE-23 回归：未配置 CACertFile 时必须保持 RootCAs=nil（使用系统根证书），
// 不能放入空的 CertPool 导致所有服务端证书都被拒绝。
func TestAuthorizerTLSConfigKeepsSystemRootsWhenNoCAFile(t *testing.T) {
	tlsCfg, err := authorizerTLSConfig(AuthorizerConfig{ServerName: "auth.internal"})
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg.RootCAs != nil {
		t.Fatal("RootCAs must be nil when CACertFile is empty")
	}
	if tlsCfg.ServerName != "auth.internal" || tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("tls config = %+v", tlsCfg)
	}

	dir := t.TempDir()
	certPath, keyPath := writeTestKeyPair(t, dir)
	mTLS, err := authorizerTLSConfig(AuthorizerConfig{
		CertFile: certPath, KeyFile: keyPath, ServerName: "auth.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if mTLS.RootCAs != nil {
		t.Fatal("mTLS without CACertFile must still use system roots")
	}
	if len(mTLS.Certificates) != 1 {
		t.Fatalf("client certificates = %d, want 1", len(mTLS.Certificates))
	}
}

func TestAuthorizerTLSConfigLoadsCustomCA(t *testing.T) {
	dir := t.TempDir()
	certPath, _ := writeTestKeyPair(t, dir)
	tlsCfg, err := authorizerTLSConfig(AuthorizerConfig{CACertFile: certPath, ServerName: "auth.internal"})
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg.RootCAs == nil {
		t.Fatal("RootCAs must be populated when CACertFile is set")
	}
	badPath := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPath, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := authorizerTLSConfig(AuthorizerConfig{CACertFile: badPath}); err == nil {
		t.Fatal("invalid CA PEM must be rejected")
	}
}
