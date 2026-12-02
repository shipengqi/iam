package mq

import (
	"context"
	"testing"
)

func TestKafkaDialerFromEnv(t *testing.T) {
	for _, key := range []string{"KAFKA_TLS", "KAFKA_SASL_MECHANISM", "KAFKA_USERNAME", "KAFKA_PASSWORD"} {
		t.Setenv(key, "")
	}
	dialer, err := kafkaDialerFromEnv()
	if err != nil || dialer.TLS != nil || dialer.SASLMechanism != nil {
		t.Fatalf("default dialer = %+v, err=%v", dialer, err)
	}

	t.Setenv("KAFKA_TLS", "true")
	t.Setenv("KAFKA_SASL_MECHANISM", "scram-sha-512")
	t.Setenv("KAFKA_USERNAME", "iam")
	t.Setenv("KAFKA_PASSWORD", "secret")
	dialer, err = kafkaDialerFromEnv()
	if err != nil || dialer.TLS == nil || dialer.SASLMechanism == nil {
		t.Fatalf("secured dialer = %+v, err=%v", dialer, err)
	}
	if name := dialer.SASLMechanism.Name(); name != "SCRAM-SHA-512" {
		t.Fatalf("mechanism = %q", name)
	}
	if _, _, err := dialer.SASLMechanism.Start(context.Background()); err != nil {
		t.Fatalf("SASL start: %v", err)
	}
}

func TestKafkaDialerRejectsInvalidSecurityConfig(t *testing.T) {
	t.Setenv("KAFKA_TLS", "")
	t.Setenv("KAFKA_SASL_MECHANISM", "plain")
	t.Setenv("KAFKA_USERNAME", "")
	t.Setenv("KAFKA_PASSWORD", "")
	if _, err := kafkaDialerFromEnv(); err == nil {
		t.Fatal("missing SASL credentials must fail closed")
	}
	t.Setenv("KAFKA_USERNAME", "iam")
	t.Setenv("KAFKA_PASSWORD", "secret")
	t.Setenv("KAFKA_SASL_MECHANISM", "unknown")
	if _, err := kafkaDialerFromEnv(); err == nil {
		t.Fatal("unknown mechanism must fail closed")
	}
}
