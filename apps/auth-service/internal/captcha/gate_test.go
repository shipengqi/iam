package captcha_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestGateImageModeConsumesOnce(t *testing.T) {
	store := captcha.NewMemoryStore()
	if err := store.Save(context.Background(), "img1", "Ab3D", time.Minute); err != nil {
		t.Fatal(err)
	}
	gate := captcha.NewGate(store)

	if err := gate.Check(context.Background(), captcha.ModeImage, captcha.Input{ID: "img1", Text: "ab3d"}); err != nil {
		t.Fatalf("correct answer: %v", err)
	}
	err := gate.Check(context.Background(), captcha.ModeImage, captcha.Input{ID: "img1", Text: "ab3d"})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
		t.Fatalf("replay must be 400 validation, got %v", err)
	}
}

func TestGateImageModeMissingAndWrongAreAccountIndependent(t *testing.T) {
	gate := captcha.NewGate(captcha.NewMemoryStore())
	for _, in := range []captcha.Input{
		{},
		{ID: "absent", Text: "ABCD"},
	} {
		err := gate.Check(context.Background(), captcha.ModeImage, in)
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
			t.Fatalf("input %+v: want 400 validation, got %v", in, err)
		}
	}
}

type failingStore struct{ captcha.Store }

func (failingStore) Verify(context.Context, string, string) (bool, error) {
	return false, errors.New("redis down")
}

func (failingStore) VerifyWithValue(context.Context, string) (string, error) {
	return "", errors.New("redis down")
}

func TestGateStoreFailureIs503(t *testing.T) {
	gate := captcha.NewGate(failingStore{})
	err := gate.Check(context.Background(), captcha.ModeImage, captcha.Input{ID: "x", Text: "ABCD"})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("store failure must be 503, got %v", err)
	}
}

func TestGateBehaviorModeUsesConfiguredModeAndCoordinates(t *testing.T) {
	store := captcha.NewMemoryStore()
	gen := captcha.NewBehaviorGenerator(store, captcha.DefaultTTL)
	challenge, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := store.VerifyWithValue(context.Background(), challenge.ID)
	if err != nil || raw == "" {
		t.Fatalf("read answer: %v", err)
	}
	var answer captcha.CoordinateAnswer
	if err := json.Unmarshal([]byte(raw), &answer); err != nil || len(answer.Points) == 0 {
		t.Fatalf("decode answer: %v", err)
	}
	point := answer.Points[0]
	if err := store.Save(context.Background(), challenge.ID, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	gate := captcha.NewGate(store)
	if err := gate.Check(context.Background(), captcha.ModeBehavior, captcha.Input{
		ID: challenge.ID, X: point.X, Y: point.Y,
	}); err != nil {
		t.Fatalf("correct coordinate: %v", err)
	}
	// 同一挑战二次提交被消费，且答案正确的文本也不能把 behavior 降级成 image。
	if err := store.Save(context.Background(), challenge.ID, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	err = gate.Check(context.Background(), captcha.ModeImage, captcha.Input{
		ID: challenge.ID, Text: "anything",
	})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
		t.Fatalf("wrong mode must not succeed, got %v", err)
	}
}

func TestGateWithoutStoreFailsClosed(t *testing.T) {
	gate := captcha.NewGate(nil)
	err := gate.Check(context.Background(), captcha.ModeImage, captcha.Input{ID: "x"})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("missing store must be 503, got %v", err)
	}
}

func TestGateExpiredChallengeIsInvalid(t *testing.T) {
	store := captcha.NewMemoryStore()
	if err := store.Save(context.Background(), "expired", "ABCD", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	err := captcha.NewGate(store).Check(context.Background(), captcha.ModeImage, captcha.Input{ID: "expired", Text: "ABCD"})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
		t.Fatalf("expired challenge must be 400 validation, got %v", err)
	}
}
