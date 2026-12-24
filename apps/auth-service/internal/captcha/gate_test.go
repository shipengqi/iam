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

func TestGateImageKindConsumesOnce(t *testing.T) {
	store := captcha.NewMemoryStore()
	if err := store.Save(context.Background(), "img1", captcha.Scope{Kind: captcha.KindImage}, "Ab3D", time.Minute); err != nil {
		t.Fatal(err)
	}
	gate := captcha.NewGate(store)

	if err := gate.Check(context.Background(), admitted("image"), nil, captcha.Input{ID: "img1", Text: "ab3d"}); err != nil {
		t.Fatalf("correct answer: %v", err)
	}
	err := gate.Check(context.Background(), admitted("image"), nil, captcha.Input{ID: "img1", Text: "ab3d"})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeCaptchaInvalid {
		t.Fatalf("replay must be CAPTCHA_INVALID, got %v", err)
	}
}

func TestGateImageChallengeKeepsCanvasSize(t *testing.T) {
	gate := captcha.NewGate(captcha.NewMemoryStore())
	challenge, err := gate.Issue(context.Background(), admitted("image"), captcha.KindImage)
	if err != nil {
		t.Fatal(err)
	}
	if challenge.Kind != captcha.KindImage || challenge.Data == "" {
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

func TestGateImageMissingAndWrongAreAccountIndependent(t *testing.T) {
	gate := captcha.NewGate(captcha.NewMemoryStore())
	for _, in := range []captcha.Input{
		{},
		{ID: "absent", Text: "ABCD"},
	} {
		err := gate.Check(context.Background(), admitted("image"), nil, in)
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeCaptchaInvalid {
			t.Fatalf("input %+v: want CAPTCHA_INVALID, got %v", in, err)
		}
	}
}

type failingStore struct{ captcha.Store }

func (failingStore) Take(context.Context, string) (captcha.Scope, string, error) {
	return captcha.Scope{}, "", errors.New("redis down")
}

func TestGateStoreFailureIs503(t *testing.T) {
	gate := captcha.NewGate(failingStore{})
	for _, mode := range []string{"image", "behavior"} {
		err := gate.Check(context.Background(), admitted(mode), nil, captcha.Input{ID: "x", Text: "ABCD"})
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
			t.Fatalf("%s store failure must be 503, got %v", mode, err)
		}
	}
}

func TestGateBehaviorUsesConfiguredTypeAndCoordinates(t *testing.T) {
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	challenge, err := gate.Issue(context.Background(), admitted("behavior"), captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := store.Take(context.Background(), challenge.ID)
	if err != nil || raw == "" {
		t.Fatalf("read answer: %v", err)
	}
	var answer struct {
		Points []struct{ X, Y, W, H int } `json:"points"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil || len(answer.Points) == 0 {
		t.Fatalf("decode answer: %v", err)
	}
	points := make([]captcha.Point, 0, len(answer.Points))
	for _, pt := range answer.Points {
		points = append(points, captcha.Point{X: pt.X, Y: pt.Y})
	}
	rearm(t, store, challenge.ID, clickScope(""), raw)
	if err := gate.Check(context.Background(), admitted("behavior"), nil, captcha.Input{
		ID: challenge.ID, Points: points,
	}); err != nil {
		t.Fatalf("correct coordinate: %v", err)
	}
}

func TestGateWithoutStoreFailsClosed(t *testing.T) {
	gate := captcha.NewGate(nil)
	err := gate.Check(context.Background(), admitted("image"), nil, captcha.Input{ID: "x"})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("missing store must be 503, got %v", err)
	}
}

func TestGateExpiredChallengeIsInvalid(t *testing.T) {
	store := captcha.NewMemoryStore()
	if err := store.Save(context.Background(), "expired", captcha.Scope{Kind: captcha.KindImage}, "ABCD", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	err := captcha.NewGate(store).Check(context.Background(), admitted("image"), nil, captcha.Input{ID: "expired", Text: "ABCD"})
	if !isValidation(err) {
		t.Fatalf("expired challenge must be CAPTCHA_INVALID, got %v", err)
	}
}
