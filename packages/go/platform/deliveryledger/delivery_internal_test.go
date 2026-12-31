package deliveryledger

import "testing"

func TestFinalDeliveryStatusAttemptCap(t *testing.T) {
	tests := []struct {
		name        string
		status      string
		attempts    int
		maxAttempts int
		want        string
	}{
		{name: "below cap stays failed", status: DeliveryFailed, attempts: 0, maxAttempts: 3, want: DeliveryFailed},
		{name: "last attempt becomes abandoned", status: DeliveryFailed, attempts: 2, maxAttempts: 3, want: DeliveryAbandoned},
		{name: "unknown below cap", status: DeliveryUnknown, attempts: 1, maxAttempts: 3, want: DeliveryUnknown},
		{name: "unknown at cap becomes abandoned", status: DeliveryUnknown, attempts: 2, maxAttempts: 3, want: DeliveryAbandoned},
		{name: "single attempt becomes abandoned", status: DeliveryFailed, attempts: 0, maxAttempts: 1, want: DeliveryAbandoned},
		{name: "success is terminal", status: DeliverySucceeded, attempts: 99, maxAttempts: 3, want: DeliverySucceeded},
		{name: "cancelled is terminal", status: DeliveryCancelled, attempts: 0, maxAttempts: 3, want: DeliveryCancelled},
		{name: "zero max falls back to default", status: DeliveryFailed, attempts: 2, maxAttempts: 0, want: DeliveryAbandoned},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := finalDeliveryStatus(tt.status, tt.attempts, tt.maxAttempts); got != tt.want {
				t.Fatalf("finalDeliveryStatus(%q, %d, %d) = %q, want %q",
					tt.status, tt.attempts, tt.maxAttempts, got, tt.want)
			}
		})
	}
}

func TestDeliveryStoreDefaultMaxAttempts(t *testing.T) {
	store := NewDeliveryStore(nil)
	if store.MaxAttempts != defaultDeliveryMaxAttempts || store.maxAttempts() != defaultDeliveryMaxAttempts {
		t.Fatalf("MaxAttempts = %d, maxAttempts() = %d", store.MaxAttempts, store.maxAttempts())
	}
	store.MaxAttempts = 0
	if got := store.maxAttempts(); got != defaultDeliveryMaxAttempts {
		t.Fatalf("zero MaxAttempts fallback = %d", got)
	}
	var nilStore *DeliveryStore
	if got := nilStore.maxAttempts(); got != defaultDeliveryMaxAttempts {
		t.Fatalf("nil store maxAttempts = %d", got)
	}
}
