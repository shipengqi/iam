package auth

import (
	"testing"
)

func TestClientCredentialsDefaultsToInsecure(t *testing.T) {
	creds, err := ClientCredentials("", "", "", "")
	if err != nil || creds == nil || creds.Info().SecurityProtocol != "insecure" {
		t.Fatalf("creds = %v, err = %v", creds, err)
	}
}

func TestClientCredentialsValidation(t *testing.T) {
	if _, err := ClientCredentials("cert.pem", "", "", ""); err == nil {
		t.Fatal("TLS without CA should fail")
	}
	if _, err := ClientCredentials("cert.pem", "key.pem", "missing-ca.pem", ""); err == nil {
		t.Fatal("missing CA file should fail")
	}
}
