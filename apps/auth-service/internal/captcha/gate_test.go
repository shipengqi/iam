package captcha_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"strings"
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

	if err := gate.Check(context.Background(), admitted("image"), captcha.Input{ID: "img1", Text: "ab3d"}); err != nil {
		t.Fatalf("correct answer: %v", err)
	}
	err := gate.Check(context.Background(), admitted("image"), captcha.Input{ID: "img1", Text: "ab3d"})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
		t.Fatalf("replay must be 400 validation, got %v", err)
	}
}

func TestGateImageChallengeKeepsCanvasSize(t *testing.T) {
	gate := captcha.NewGate(captcha.NewMemoryStore())
	challenge, err := gate.Issue(context.Background(), admitted("image"))
	if err != nil {
		t.Fatal(err)
	}
	if challenge.Mode != captcha.ModeImage || challenge.Data == "" {
		t.Fatalf("image challenge = %+v", challenge)
	}
	encoded := challenge.Data
	if i := strings.Index(encoded, "base64,"); i >= 0 {
		encoded = encoded[i+len("base64,"):]
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if got := img.Bounds().Size(); got.X != 120 || got.Y != 40 {
		t.Fatalf("captcha size = %dx%d, want 120x40", got.X, got.Y)
	}
}

func TestGateImageModeMissingAndWrongAreAccountIndependent(t *testing.T) {
	gate := captcha.NewGate(captcha.NewMemoryStore())
	for _, in := range []captcha.Input{
		{},
		{ID: "absent", Text: "ABCD"},
	} {
		err := gate.Check(context.Background(), admitted("image"), in)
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
	for _, mode := range []string{"image", "behavior"} {
		err := gate.Check(context.Background(), admitted(mode), captcha.Input{ID: "x", Text: "ABCD"})
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
			t.Fatalf("%s store failure must be 503, got %v", mode, err)
		}
	}
}

func TestGateBehaviorModeUsesConfiguredModeAndCoordinates(t *testing.T) {
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	challenge, err := gate.Issue(context.Background(), admitted("behavior"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := store.VerifyWithValue(context.Background(), challenge.ID)
	if err != nil || raw == "" {
		t.Fatalf("read answer: %v", err)
	}
	var answer struct {
		Points []struct{ X, Y, W, H int } `json:"points"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil || len(answer.Points) == 0 {
		t.Fatalf("decode answer: %v", err)
	}
	point := answer.Points[0]
	if err := store.Save(context.Background(), challenge.ID, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(context.Background(), admitted("behavior"), captcha.Input{
		ID: challenge.ID, X: point.X, Y: point.Y,
	}); err != nil {
		t.Fatalf("correct coordinate: %v", err)
	}
	// 二次提交被消费；带上 text 也不能把 behavior 降级成 image。
	if err := store.Save(context.Background(), challenge.ID, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	err = gate.Check(context.Background(), admitted("behavior"), captcha.Input{
		ID: challenge.ID, Text: "anything",
	})
	if !isValidation(err) {
		t.Fatalf("wrong mode must not succeed, got %v", err)
	}
}

func TestGateWithoutStoreFailsClosed(t *testing.T) {
	gate := captcha.NewGate(nil)
	err := gate.Check(context.Background(), admitted("image"), captcha.Input{ID: "x"})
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
	err := captcha.NewGate(store).Check(context.Background(), admitted("image"), captcha.Input{ID: "expired", Text: "ABCD"})
	if !isValidation(err) {
		t.Fatalf("expired challenge must be 400 validation, got %v", err)
	}
}
