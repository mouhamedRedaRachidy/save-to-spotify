package cmd

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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

func TestGetValidTokenFromEnv_NoRefreshToken(t *testing.T) {
	t.Setenv(config.EnvVarAuthToken, "plain-token")
	t.Setenv(config.EnvVarRefreshToken, "")

	token, err := getValidToken()
	if err != nil {
		t.Fatalf("getValidToken: %v", err)
	}
	if token.AccessToken != "plain-token" {
		t.Errorf("AccessToken = %q, want %q", token.AccessToken, "plain-token")
	}
	if token.TokenType != "Bearer" {
		t.Errorf("TokenType = %q, want %q", token.TokenType, "Bearer")
	}
}

func TestGetValidTokenFromEnv_WithRefreshTokenNonExpired(t *testing.T) {
	// Create a JWT that expires in 1 hour
	exp := time.Now().Add(1 * time.Hour).Unix()
	jwt := makeTestJWT(exp)

	t.Setenv(config.EnvVarAuthToken, jwt)
	t.Setenv(config.EnvVarRefreshToken, "test-refresh")
	t.Setenv(config.EnvVarDPoPKey, "")

	token, err := getValidToken()
	if err != nil {
		t.Fatalf("getValidToken: %v", err)
	}
	if token.AccessToken != jwt {
		t.Errorf("AccessToken = %q, want %q", token.AccessToken, jwt)
	}
}

func TestGetValidTokenFromEnv_ExpiredJWTAutoRefresh(t *testing.T) {
	// Create a JWT that expired 1 hour ago
	exp := time.Now().Add(-1 * time.Hour).Unix()
	jwt := makeTestJWT(exp)

	// Start a mock token server for the refresh
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify it's a refresh token request
		if err := r.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}
		if r.Form.Get("grant_type") != "refresh_token" {
			t.Errorf("grant_type = %q, want refresh_token", r.Form.Get("grant_type"))
		}
		if r.Form.Get("refresh_token") != "test-refresh" {
			t.Errorf("refresh_token = %q, want test-refresh", r.Form.Get("refresh_token"))
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "new-access-token",
			"token_type":    "Bearer",
			"expires_in":    3600,
			"refresh_token": "new-refresh-token",
			"scope":         "sts-content-management",
		})
	}))
	defer server.Close()

	// Override token URL
	oldTokenURL := config.TokenURL
	config.TokenURL = server.URL
	t.Cleanup(func() { config.TokenURL = oldTokenURL })

	t.Setenv(config.EnvVarAuthToken, jwt)
	t.Setenv(config.EnvVarRefreshToken, "test-refresh")
	t.Setenv(config.EnvVarDPoPKey, "")

	token, err := getValidToken()
	if err != nil {
		t.Fatalf("getValidToken: %v", err)
	}
	if token.AccessToken != "new-access-token" {
		t.Errorf("AccessToken = %q, want %q", token.AccessToken, "new-access-token")
	}
	if token.RefreshToken != "new-refresh-token" {
		t.Errorf("RefreshToken = %q, want %q", token.RefreshToken, "new-refresh-token")
	}
}

func TestGetValidTokenFromEnv_ExpiredJWTWithDPoPKey(t *testing.T) {
	// Create a JWT that expired 1 hour ago
	exp := time.Now().Add(-1 * time.Hour).Unix()
	jwt := makeTestJWT(exp)

	// Generate a real DPoP key
	dpKey, err := auth.GenerateDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	keyData, err := dpKey.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify DPoP proof is present
		if r.Header.Get("DPoP") == "" {
			t.Error("DPoP proof header is required for DPoP-bound refresh")
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "dpop-refreshed-token",
			"token_type":    "DPoP",
			"expires_in":    3600,
			"refresh_token": "dpop-refresh-2",
			"scope":         "sts-content-management",
		})
	}))
	defer server.Close()

	oldTokenURL := config.TokenURL
	config.TokenURL = server.URL
	t.Cleanup(func() { config.TokenURL = oldTokenURL })

	t.Setenv(config.EnvVarAuthToken, jwt)
	t.Setenv(config.EnvVarRefreshToken, "dpop-refresh")
	t.Setenv(config.EnvVarDPoPKey, string(keyData))

	token, err := getValidToken()
	if err != nil {
		t.Fatalf("getValidToken: %v", err)
	}
	if token.AccessToken != "dpop-refreshed-token" {
		t.Errorf("AccessToken = %q, want %q", token.AccessToken, "dpop-refreshed-token")
	}
}

func TestHandleAuthExport_Text(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "export-test-token")
	t.Setenv(config.EnvVarRefreshToken, "export-test-refresh")

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := handleAuthExport([]string{})

	w.Close()
	os.Stdout = old

	if err != nil {
		t.Fatalf("handleAuthExport: %v", err)
	}

	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	output := string(buf[:n])

	if !strings.Contains(output, "export SAVE_TO_SPOTIFY_AUTH_TOKEN=") {
		t.Errorf("output missing AUTH_TOKEN export: %s", output)
	}
	if !strings.Contains(output, "export SAVE_TO_SPOTIFY_REFRESH_TOKEN=") {
		t.Errorf("output missing REFRESH_TOKEN export: %s", output)
	}
}

func TestHandleAuthExport_JSON(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv(config.EnvVarAuthToken, "json-export-token")
	t.Setenv(config.EnvVarRefreshToken, "json-export-refresh")

	config.SetJSONMode()
	t.Cleanup(config.ResetJSONMode)

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := handleAuthExport([]string{"--json"})

	w.Close()
	os.Stdout = old

	if err != nil {
		t.Fatalf("handleAuthExport: %v", err)
	}

	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	output := string(buf[:n])

	var parsed map[string]any
	if err := json.Unmarshal([]byte(output), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v\noutput: %s", err, output)
	}
	if parsed["SAVE_TO_SPOTIFY_AUTH_TOKEN"] != "json-export-token" {
		t.Errorf("AUTH_TOKEN = %v, want json-export-token", parsed["SAVE_TO_SPOTIFY_AUTH_TOKEN"])
	}
	if parsed["SAVE_TO_SPOTIFY_REFRESH_TOKEN"] != "json-export-refresh" {
		t.Errorf("REFRESH_TOKEN = %v, want json-export-refresh", parsed["SAVE_TO_SPOTIFY_REFRESH_TOKEN"])
	}
}

func TestShellQuote(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "simple", want: "'simple'"},
		{input: "with'single'quotes", want: "'with'\\''single'\\''quotes'"},
		{input: "with spaces", want: "'with spaces'"},
		{input: "", want: "''"},
	}
	for _, tt := range tests {
		got := shellQuote(tt.input)
		if got != tt.want {
			t.Errorf("shellQuote(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

// makeTestJWT creates a minimal unsigned JWT with the given exp claim.
func makeTestJWT(exp int64) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, exp)))
	return header + "." + payload + ".fakesig"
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
