package jwt

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func b64e(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func makeJWT(claimsMap map[string]any) string {
	header := b64e([]byte(`{"alg":"ES256","typ":"JWT"}`))
	payload, _ := json.Marshal(claimsMap)
	return header + "." + b64e(payload) + ".fakesig"
}

func TestDecodeExpiry_ValidJWT(t *testing.T) {
	want := time.Now().Add(1 * time.Hour).Truncate(time.Second)
	token := makeJWT(map[string]any{"exp": want.Unix()})

	got, err := DecodeExpiry(token)
	if err != nil {
		t.Fatalf("DecodeExpiry: %v", err)
	}
	if !got.Equal(want) {
		t.Errorf("DecodeExpiry = %v, want %v", got, want)
	}
}

func TestDecodeExpiry_ExpiredToken(t *testing.T) {
	want := time.Now().Add(-1 * time.Hour).Truncate(time.Second)
	token := makeJWT(map[string]any{"exp": want.Unix()})

	got, err := DecodeExpiry(token)
	if err != nil {
		t.Fatalf("DecodeExpiry: %v", err)
	}
	if !got.Equal(want) {
		t.Errorf("DecodeExpiry = %v, want %v", got, want)
	}
}

func TestDecodeExpiry_InvalidToken(t *testing.T) {
	_, err := DecodeExpiry("not-a-jwt")
	if err == nil {
		t.Fatal("expected error for non-JWT token")
	}
}

func TestDecodeExpiry_NoExpClaim(t *testing.T) {
	token := makeJWT(map[string]any{"sub": "test"})
	_, err := DecodeExpiry(token)
	if err == nil {
		t.Fatal("expected error for JWT without exp claim")
	}
}

func TestDecodeExpiry_InvalidBase64(t *testing.T) {
	token := fmt.Sprintf("header.%s.sig", "!!!invalid-base64!!!")
	_, err := DecodeExpiry(token)
	if err == nil {
		t.Fatal("expected error for invalid base64")
	}
}
