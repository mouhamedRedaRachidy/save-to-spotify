package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/spotify/save-to-spotify/auth"
	"github.com/spotify/save-to-spotify/config"
)

func TestGetValidToken_EnvVarClearsDPoPKey(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "env-token")

	oldKey := dpopKey
	dpopKey, _ = auth.GenerateDPoPKey()
	t.Cleanup(func() { dpopKey = oldKey })

	_, err := getValidToken()
	if err != nil {
		t.Fatalf("getValidToken: %v", err)
	}

	if dpopKey != nil {
		t.Errorf("dpopKey should be nil when using %s", config.EnvVarAuthToken)
	}
}

func TestGetValidToken_LoadsDPoPKey(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "")

	token := &config.TokenData{
		AccessToken:  "file-token",
		RefreshToken: "file-refresh",
		TokenType:    "Bearer",
		ExpiresAt:    time.Now().Add(24 * time.Hour),
		Scopes:       "user-read-private",
	}
	if err := config.SaveToken(token); err != nil {
		t.Fatal(err)
	}

	key, _ := auth.GenerateDPoPKey()
	keyData, _ := key.MarshalJSON()
	if err := config.SaveDPoPKey(keyData); err != nil {
		t.Fatal(err)
	}

	oldKey := dpopKey
	dpopKey = nil
	t.Cleanup(func() { dpopKey = oldKey })

	_, err := getValidToken()
	if err != nil {
		t.Fatalf("getValidToken: %v", err)
	}

	if dpopKey == nil {
		t.Error("dpopKey should be loaded from disk")
	}
}

func TestGetValidToken_NoDPoPKeyFile(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "")

	token := &config.TokenData{
		AccessToken:  "file-token",
		RefreshToken: "file-refresh",
		TokenType:    "Bearer",
		ExpiresAt:    time.Now().Add(24 * time.Hour),
		Scopes:       "user-read-private",
	}
	if err := config.SaveToken(token); err != nil {
		t.Fatal(err)
	}

	oldKey := dpopKey
	dpopKey, _ = auth.GenerateDPoPKey() // set to non-nil
	t.Cleanup(func() { dpopKey = oldKey })

	_, err := getValidToken()
	if err != nil {
		t.Fatalf("getValidToken: %v", err)
	}

	if dpopKey != nil {
		t.Error("dpopKey should be nil when no key file exists")
	}
}

func TestGetValidToken_CorruptDPoPKey(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "")

	token := &config.TokenData{
		AccessToken:  "file-token",
		RefreshToken: "file-refresh",
		TokenType:    "Bearer",
		ExpiresAt:    time.Now().Add(24 * time.Hour),
		Scopes:       "user-read-private",
	}
	if err := config.SaveToken(token); err != nil {
		t.Fatal(err)
	}

	// Write a corrupt DPoP key file
	if err := config.SaveDPoPKey([]byte("not valid json")); err != nil {
		t.Fatal(err)
	}

	oldKey := dpopKey
	t.Cleanup(func() { dpopKey = oldKey })

	_, err := getValidToken()
	if err == nil {
		t.Fatal("expected error for corrupt DPoP key")
	}
	if !strings.Contains(err.Error(), "DPoP key") {
		t.Errorf("error = %q, should mention DPoP key", err)
	}
}

func TestGetValidToken_EnvVarWithRefreshToken(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "env-token-123")
	t.Setenv(config.EnvVarRefreshToken, "env-refresh-456")

	token, err := getValidToken()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// No DPoP key and no network — refresh will fail, so fall back to the
	// original env var access token.
	if token.AccessToken != "env-token-123" {
		t.Errorf("AccessToken = %q, want %q", token.AccessToken, "env-token-123")
	}
	if token.TokenType != "Bearer" {
		t.Errorf("TokenType = %q, want %q", token.TokenType, "Bearer")
	}
}

func TestGetValidToken_EnvVarRefreshWithSavedToken(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "stale-env-token")
	t.Setenv(config.EnvVarRefreshToken, "env-refresh-456")

	// Save a valid token to disk (simulates a previous successful refresh)
	savedToken := &config.TokenData{
		AccessToken:  "saved-refreshed-token",
		RefreshToken: "env-refresh-456",
		TokenType:    "Bearer",
		ExpiresAt:    time.Now().Add(24 * time.Hour),
		Scopes:       "sts-content-management",
	}
	if err := config.SaveToken(savedToken); err != nil {
		t.Fatal(err)
	}

	token, err := getValidToken()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should prefer the valid saved token over the stale env var token
	if token.AccessToken != "saved-refreshed-token" {
		t.Errorf("AccessToken = %q, want %q", token.AccessToken, "saved-refreshed-token")
	}
}

func TestGetValidToken_EnvVarRefreshWithExpiredSavedToken(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "env-token-123")
	t.Setenv(config.EnvVarRefreshToken, "env-refresh-456")

	// Save an expired token to disk
	expiredToken := &config.TokenData{
		AccessToken:  "expired-token",
		RefreshToken: "env-refresh-456",
		TokenType:    "Bearer",
		ExpiresAt:    time.Now().Add(-1 * time.Hour),
		Scopes:       "sts-content-management",
	}
	if err := config.SaveToken(expiredToken); err != nil {
		t.Fatal(err)
	}

	token, err := getValidToken()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Expired saved token should be ignored, refresh will
	// fail (no network), so we fall back to the env var token.
	if token.AccessToken != "env-token-123" {
		t.Errorf("AccessToken = %q, want %q", token.AccessToken, "env-token-123")
	}
}

func TestGetValidToken_EnvVarRefreshDPoPKeyFromEnv(t *testing.T) {
	// Generate a DPoP key and set it as an env var alongside both tokens
	key, err := auth.GenerateDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	keyData, err := key.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "test-access-token")
	t.Setenv(config.EnvVarRefreshToken, "test-refresh-token")
	t.Setenv(config.EnvVarDPoPKey, string(keyData))

	oldKey := dpopKey
	dpopKey = nil
	t.Cleanup(func() { dpopKey = oldKey })

	_, err = getValidToken()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// dpopKey should be loaded from the env var
	if dpopKey == nil {
		t.Fatalf("dpopKey should be loaded from %s env var", config.EnvVarDPoPKey)
	}
}

func TestGetValidToken_EnvVarRefreshDPoPKeyFromDisk(t *testing.T) {
	key, err := auth.GenerateDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	keyData, err := key.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "test-access-token")
	t.Setenv(config.EnvVarRefreshToken, "test-refresh-token")
	// Intentionally NOT setting SAVE_TO_SPOTIFY_DPOP_KEY

	if err := config.SaveDPoPKey(keyData); err != nil {
		t.Fatal(err)
	}

	oldKey := dpopKey
	dpopKey = nil
	t.Cleanup(func() { dpopKey = oldKey })

	_, err = getValidToken()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if dpopKey == nil {
		t.Fatalf("dpopKey should be loaded from disk when %s is not set", config.EnvVarDPoPKey)
	}
}

func TestAPIRequests_UseBearerWithDPoP(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "")

	// Save DPoP key to disk
	key, _ := auth.GenerateDPoPKey()
	keyData, _ := key.MarshalJSON()
	if err := config.SaveDPoPKey(keyData); err != nil {
		t.Fatal(err)
	}
	oldKey := dpopKey
	t.Cleanup(func() { dpopKey = oldKey })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/shows" {
			http.Error(w, "not found", 404)
			return
		}

		// API requests should use Bearer, not DPoP
		authHeader := r.Header.Get("Authorization")
		if authHeader != "Bearer dpop-test-token" {
			t.Errorf("Authorization = %q, want Bearer dpop-test-token", authHeader)
		}
		if r.Header.Get("DPoP") != "" {
			t.Error("DPoP proof should not be sent to API endpoints")
		}

		w.WriteHeader(201)
		json.NewEncoder(w).Encode(showCreateResponse{
			ShowURI: "spotify:show:dpop123",
		})
	}))
	defer server.Close()

	token := &config.TokenData{
		AccessToken:  "dpop-test-token",
		RefreshToken: "test-refresh",
		TokenType:    "Bearer",
		ExpiresAt:    time.Now().Add(24 * time.Hour),
		Scopes:       "user-read-private",
	}
	if err := config.SaveToken(token); err != nil {
		t.Fatal(err)
	}

	original := config.BackendBaseURL
	config.BackendBaseURL = server.URL
	t.Cleanup(func() { config.BackendBaseURL = original })

	err := handleShowsCreate([]string{"--title", "DPoP Test Show"})
	if err != nil {
		t.Fatalf("handleShowsCreate: %v", err)
	}
}
