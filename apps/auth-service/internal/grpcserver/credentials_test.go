package grpcserver

import (
	"crypto/rand"
	"crypto/rsa"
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

func writeTestCert(t *testing.T, dir, cn string) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:                  cn == "ca",
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, cn+".crt")
	keyPath := filepath.Join(dir, cn+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestServerCredentialsDefaultsToInsecure(t *testing.T) {
	cfg, err := ServerTLSConfig("", "", "")
	if err != nil || cfg != nil {
		t.Fatalf("cfg = %v, err = %v", cfg, err)
	}
	creds, err := ServerCredentials("", "", "")
	if err != nil || creds == nil || creds.Info().SecurityProtocol != "insecure" {
		t.Fatalf("creds = %v, err = %v", creds, err)
	}
}

func TestServerTLSConfigRequiresCertAndKeyPair(t *testing.T) {
	if _, err := ServerTLSConfig("cert.pem", "", ""); err == nil {
		t.Fatal("cert without key should fail")
	}
	if _, err := ServerTLSConfig("", "key.pem", ""); err == nil {
		t.Fatal("key without cert should fail")
	}
}

func TestServerTLSConfigLoadsCertAndClientCA(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTestCert(t, dir, "server")
	ca, _ := writeTestCert(t, dir, "ca")
	cfg, err := ServerTLSConfig(cert, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Certificates) != 1 || cfg.ClientAuth != tls.NoClientCert || cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("tls config = %+v", cfg)
	}
	cfg, err = ServerTLSConfig(cert, key, ca)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil {
		t.Fatalf("mTLS config = %+v", cfg)
	}
}

func TestServerTLSConfigRejectsInvalidCA(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTestCert(t, dir, "server")
	bad := filepath.Join(dir, "bad-ca.pem")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ServerTLSConfig(cert, key, bad); err == nil {
		t.Fatal("invalid CA should fail")
	}
}
