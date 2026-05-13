package cmd

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spotify/save-to-spotify/auth"
	"github.com/spotify/save-to-spotify/config"
	"github.com/spotify/save-to-spotify/internal/jwt"
)

const callbackTimeout = 5 * time.Minute

func printAuthUsage() {
	fmt.Printf(`Usage: %s auth <command>

Commands:
  login    Authenticate with Spotify
  status   Show current authentication status
  logout   Remove stored credentials
  export   Print environment variable exports for CI/CD
  refresh  Force-refresh the stored token (file or env)
`, binName)
}

func handleAuth(args []string) error {
	if len(args) == 0 {
		printAuthUsage()
		return nil
	}

	switch args[0] {
	case "login":
		return handleLogin(args[1:])
	case "status":
		if len(args) > 1 && isHelp(args[1]) {
			fmt.Printf("Usage: %s auth status\n\nShow current authentication status.\n", binName)
			return nil
		}
		return handleStatus()
	case "logout":
		if len(args) > 1 && isHelp(args[1]) {
			fmt.Printf("Usage: %s auth logout\n\nRemove stored credentials.\n", binName)
			return nil
		}
		return handleLogout()
	case "export":
		if len(args) > 1 && isHelp(args[1]) {
			fmt.Printf("Usage: %s auth export [--json]\n\nPrint environment variable exports for CI/CD setup.\n", binName)
			return nil
		}
		return handleAuthExport(args[1:])
	case "refresh":
		if len(args) > 1 && isHelp(args[1]) {
			fmt.Printf("Usage: %s auth refresh\n\nForce-refresh the stored token (file or env).\n", binName)
			return nil
		}
		return handleAuthRefresh()
	case "-h", "--help", "help":
		printAuthUsage()
		return nil
	default:
		return fmt.Errorf("unknown auth subcommand: %s", args[0])
	}
}

func handleLogin(args []string) error {
	noBrowser := false
	port := config.RedirectPort

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-h", "--help":
			fmt.Printf(`Usage: %s auth login [flags]

Authenticate with Spotify via OAuth (PKCE).

Flags:
  --no-browser     Don't open a browser (for headless/remote servers)
  --port <port>    Local callback port (default: 8085)
`, binName)
			return nil
		case "--no-browser":
			noBrowser = true
		case "--port":
			if i+1 >= len(args) {
				return fmt.Errorf("--port requires a value")
			}
			i++
			p, err := strconv.Atoi(args[i])
			if err != nil {
				return fmt.Errorf("invalid port: %s", args[i])
			}
			port = p
		}
	}

	verifier, err := auth.GenerateCodeVerifier()
	if err != nil {
		return fmt.Errorf("failed to generate code verifier: %w", err)
	}
	challenge := auth.GenerateCodeChallenge(verifier)

	state, err := auth.GenerateState()
	if err != nil {
		return fmt.Errorf("failed to generate state: %w", err)
	}

	dpKey, err := auth.GenerateDPoPKey()
	if err != nil {
		return fmt.Errorf("failed to generate DPoP key: %w", err)
	}

	authURL := auth.BuildAuthURL(port, state, challenge, dpKey.Thumbprint())

	if noBrowser {
		return loginHeadless(authURL, verifier, port, state, dpKey)
	}
	return loginWithBrowser(authURL, verifier, port, state, dpKey)
}

func loginWithBrowser(authURL, verifier string, port int, state string, dpKey *auth.DPoPKey) error {
	srv, resultCh, err := auth.StartCallbackServer(port, state)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Could not start local server: %v\n", err)
		fmt.Println("Falling back to manual mode...")
		return loginHeadless(authURL, verifier, port, state, dpKey)
	}

	fmt.Println("Opening browser for Spotify authentication...")
	fmt.Println()

	if err := auth.OpenBrowser(authURL); err != nil {
		fmt.Fprintf(os.Stderr, "Could not open browser: %v\n", err)
		fmt.Println("Falling back to manual mode...")
		srv.Close()
		return loginHeadless(authURL, verifier, port, state, dpKey)
	}

	fmt.Println("Waiting for authentication in the browser...")
	fmt.Printf("If the browser didn't open, visit:\n  %s\n\n", authURL)

	result, err := auth.WaitForCallback(srv, resultCh, callbackTimeout)
	if err != nil {
		return err
	}

	return exchangeAndSave(result.Code, verifier, port, dpKey)
}

func loginHeadless(authURL, verifier string, port int, state string, dpKey *auth.DPoPKey) error {
	fmt.Println("Open this URL in any browser to authenticate:")
	fmt.Println()
	fmt.Printf("  %s\n", authURL)
	fmt.Println()
	fmt.Println("After authorizing, you'll be redirected to a localhost URL.")
	fmt.Println("(It may show a connection error — that's expected on remote servers.)")
	fmt.Println()
	fmt.Print("Paste the full redirect URL here: ")

	reader := bufio.NewReader(os.Stdin)
	input, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("failed to read input: %w", err)
	}

	code, err := auth.ExtractCodeFromURL(input, state)
	if err != nil {
		return err
	}

	return exchangeAndSave(code, verifier, port, dpKey)
}

func exchangeAndSave(code, verifier string, port int, dpKey *auth.DPoPKey) error {
	fmt.Print("Exchanging authorization code for tokens...")

	token, err := auth.ExchangeCode(httpClient, code, verifier, port, dpKey)
	if err != nil {
		fmt.Println(" ✗")
		return err
	}
	fmt.Println(" ✓")

	if err := config.SaveToken(token); err != nil {
		return fmt.Errorf("authenticated but failed to save token: %w", err)
	}

	keyData, err := dpKey.MarshalJSON()
	if err != nil {
		return fmt.Errorf("authenticated but failed to marshal DPoP key: %w", err)
	}
	if err := config.SaveDPoPKey(keyData); err != nil {
		return fmt.Errorf("authenticated but failed to save DPoP key: %w", err)
	}

	path, _ := config.TokenPath()
	fmt.Println()
	fmt.Println("✓ Successfully authenticated with Spotify!")
	fmt.Printf("  Token saved to %s\n", path)
	fmt.Printf("  Expires at %s\n", token.ExpiresAt.Local().Format(time.RFC822))

	return nil
}

type authStatusOutput struct {
	Authenticated    bool   `json:"authenticated"`
	TokenValid       bool   `json:"token_valid,omitempty"`
	ExpiresInSeconds int    `json:"expires_in_seconds,omitempty"`
	Scopes           string `json:"scopes,omitempty"`
}

func handleStatus() error {
	if t := os.Getenv(config.EnvVarAuthToken); t != "" {
		if config.JSONMode() {
			rt := os.Getenv(config.EnvVarRefreshToken)
			out := authStatusOutput{
				Authenticated: true,
				TokenValid:    true,
			}
			if rt != "" {
				// Try JWT decoding for more precise status
				if exp, err := jwt.DecodeExpiry(t); err == nil {
					out.TokenValid = time.Now().Before(exp.Add(-60 * time.Second))
					out.ExpiresInSeconds = int(time.Until(exp).Seconds())
				}
			}
			return printJSON(out)
		}
		fmt.Printf("Status: Authenticated (via %s)\n", config.EnvVarAuthToken)
		fmt.Println("  Source:  environment variable")
		if rt := os.Getenv(config.EnvVarRefreshToken); rt != "" {
			fmt.Println("  Refresh: enabled (auto-refresh on expiry)")
			if exp, err := jwt.DecodeExpiry(t); err == nil {
				if time.Now().After(exp.Add(-60 * time.Second)) {
					fmt.Printf("  Token:   Expired (will auto-refresh on next use)\n")
				} else {
					remaining := time.Until(exp).Round(time.Second)
					fmt.Printf("  Token:   Valid (expires in %s)\n", remaining)
				}
			} else {
				fmt.Println("  Token:   Valid (non-JWT, refresh on 401)")
			}
		} else {
			fmt.Println("  Token:   Valid (no refresh available)")
		}
		return nil
	}

	token, err := config.LoadToken()
	if err != nil {
		if config.JSONMode() {
			return printJSON(authStatusOutput{Authenticated: false})
		}
		fmt.Println("Status: Not authenticated")
		fmt.Printf("  Run `%s auth login` to get started.\n", binName)
		return nil
	}

	if config.JSONMode() {
		valid := !token.IsExpired()
		out := authStatusOutput{
			Authenticated:    true,
			TokenValid:       valid,
			ExpiresInSeconds: int(time.Until(token.ExpiresAt).Seconds()),
			Scopes:           token.Scopes,
		}
		return printJSON(out)
	}

	path, _ := config.TokenPath()
	fmt.Println("Status: Authenticated")
	fmt.Printf("  Token file:  %s\n", path)
	fmt.Printf("  Scopes:      %s\n", token.Scopes)

	if token.IsExpired() {
		fmt.Println("  Token:       Expired (will auto-refresh on next use)")
	} else {
		remaining := time.Until(token.ExpiresAt).Round(time.Second)
		fmt.Printf("  Token:       Valid (expires in %s)\n", remaining)
	}

	return nil
}

func handleLogout() error {
	if err := config.DeleteToken(); err != nil {
		return err
	}
	if err := config.DeleteDPoPKey(); err != nil {
		return err
	}
	if config.JSONMode() {
		return printJSON(map[string]bool{"ok": true})
	}
	fmt.Println("✓ Logged out. Stored credentials removed.")
	return nil
}

func handleToken() error {
	token, err := getValidToken()
	if err != nil {
		return err
	}
	if config.JSONMode() {
		return printJSON(map[string]any{"access_token": token.AccessToken})
	}
	fmt.Print(token.AccessToken)
	return nil
}

// getValidToken loads the token and refreshes if expired.
// It also loads the DPoP key into the package-level dpopKey variable.
// When SAVE_TO_SPOTIFY_AUTH_TOKEN is set and SAVE_TO_SPOTIFY_REFRESH_TOKEN
// is also set, it may auto-refresh the token if the JWT expiry indicates
// the access token has expired.
func getValidToken() (*config.TokenData, error) {
	if t := os.Getenv(config.EnvVarAuthToken); t != "" {
		return getValidTokenFromEnv(t)
	}

	token, err := config.LoadToken()
	if err != nil {
		return nil, err
	}

	// Load DPoP key if available. Error means the key file exists but is
	// corrupt/unreadable — fail loudly rather than silently falling back to
	// Bearer (which would cause 401s for DPoP-bound tokens).
	if err := loadDPoPKey(); err != nil {
		return nil, fmt.Errorf("DPoP key is corrupt — run `%s auth login` again: %w", binName, err)
	}

	if !token.IsExpired() {
		return token, nil
	}

	info("Token expired, refreshing...\n")
	newToken, err := auth.RefreshAccessToken(httpClient, token.RefreshToken, dpopKey)
	if err != nil {
		return nil, fmt.Errorf("token refresh failed — run `%s auth login` again: %w", binName, err)
	}

	if newToken.RefreshToken == "" {
		newToken.RefreshToken = token.RefreshToken
	}

	if err := config.SaveToken(newToken); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not save refreshed token: %v\n", err)
	}

	return newToken, nil
}

// getValidTokenFromEnv handles auth when SAVE_TO_SPOTIFY_AUTH_TOKEN is set.
// If SAVE_TO_SPOTIFY_REFRESH_TOKEN is also set, it can auto-refresh expired
// tokens by decoding the JWT expiry.
func getValidTokenFromEnv(accessToken string) (*config.TokenData, error) {
	dpopKey = nil

	refreshToken := os.Getenv(config.EnvVarRefreshToken)
	if refreshToken == "" {
		return &config.TokenData{
			AccessToken: accessToken,
			TokenType:   "Bearer",
		}, nil
	}

	expiresAt, err := jwt.DecodeExpiry(accessToken)
	if err != nil || time.Now().After(expiresAt.Add(-60*time.Second)) {
		// Token is expired or we can't decode JWT — try to refresh
		if err == nil {
			info("Token (from env) expired at %s, refreshing...\n", expiresAt.Local().Format(time.RFC822))
		}

		if dpKey := os.Getenv(config.EnvVarDPoPKey); dpKey != "" {
			key, err := auth.UnmarshalDPoPKey([]byte(dpKey))
			if err != nil {
				return nil, fmt.Errorf("invalid %s: %w", config.EnvVarDPoPKey, err)
			}
			dpopKey = key
		}

		newToken, err := auth.RefreshAccessToken(httpClient, refreshToken, dpopKey)
		if err != nil {
			return nil, fmt.Errorf("token refresh failed (check %s): %w", config.EnvVarRefreshToken, err)
		}

		if newToken.RefreshToken == "" {
			newToken.RefreshToken = refreshToken
		}

		info("Token refreshed — new expiry: %s\n", newToken.ExpiresAt.Local().Format(time.RFC822))
		return newToken, nil
	}

	return &config.TokenData{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		TokenType:    "Bearer",
	}, nil
}

// handleAuthExport prints shell-exportable environment variables for CI/CD.
func handleAuthExport(args []string) error {
	jsonOutput := false
	for _, a := range args {
		if a == "--json" {
			jsonOutput = true
		} else if a == "-h" || a == "--help" {
			fmt.Printf("Usage: %s auth export [--json]\n\nPrint environment variable exports for CI/CD setup.\n", binName)
			return nil
		}
	}

	// Prefer env var, fall back to file-based token
	token, err := func() (*config.TokenData, error) {
		if t := os.Getenv(config.EnvVarAuthToken); t != "" {
			return &config.TokenData{AccessToken: t}, nil
		}
		return config.LoadToken()
	}()
	if err != nil {
		return err
	}

	// Get refresh token from env var or file-based token
	refreshToken := os.Getenv(config.EnvVarRefreshToken)
	if refreshToken == "" && token.RefreshToken != "" {
		refreshToken = token.RefreshToken
	}

	// Get DPoP key from env var or disk
	dpKey := os.Getenv(config.EnvVarDPoPKey)
	if dpKey == "" {
		data, err := config.LoadDPoPKey()
		if err == nil && data != nil {
			dpKey = string(data)
		}
	}

	if jsonOutput {
		out := map[string]any{
			"SAVE_TO_SPOTIFY_AUTH_TOKEN": token.AccessToken,
		}
		if refreshToken != "" {
			out["SAVE_TO_SPOTIFY_REFRESH_TOKEN"] = refreshToken
		}
		if dpKey != "" {
			out["SAVE_TO_SPOTIFY_DPOP_KEY"] = dpKey
		}
		return printJSON(out)
	}

	fmt.Printf("export %s=%s\n", config.EnvVarAuthToken, shellQuote(token.AccessToken))
	if refreshToken != "" {
		fmt.Printf("export %s=%s\n", config.EnvVarRefreshToken, shellQuote(refreshToken))
	}
	if dpKey != "" {
		fmt.Printf("export %s=%s\n", config.EnvVarDPoPKey, shellQuote(dpKey))
	}
	return nil
}

// handleAuthRefresh forces a token refresh for file-based or env-var-based tokens.
func handleAuthRefresh() error {
	token, err := getValidToken()
	if err != nil {
		return err
	}

	if config.JSONMode() {
		return printJSON(map[string]any{
			"access_token": token.AccessToken,
			"expires_at":   token.ExpiresAt,
		})
	}

	fmt.Println("Token refreshed successfully.")
	fmt.Printf("  Expires at: %s\n", token.ExpiresAt.Local().Format(time.RFC822))
	return nil
}

// shellQuote quotes a string for safe use in shell export statements.
func shellQuote(s string) string {
	// Use single quotes, escape any single quotes inside
	escaped := strings.ReplaceAll(s, "'", "'\\''")
	return "'" + escaped + "'"
}

// loadDPoPKey loads the persisted DPoP key into the package-level dpopKey variable.
// Returns nil when no key file exists (legitimate Bearer fallback).
// Returns an error when the file exists but can't be read or parsed — the caller
// should fail rather than silently downgrade to Bearer.
func loadDPoPKey() error {
	keyData, err := config.LoadDPoPKey()
	if err != nil {
		dpopKey = nil
		return fmt.Errorf("failed to read DPoP key: %w", err)
	}
	if keyData == nil {
		dpopKey = nil
		return nil
	}
	key, err := auth.UnmarshalDPoPKey(keyData)
	if err != nil {
		dpopKey = nil
		return fmt.Errorf("failed to parse DPoP key: %w", err)
	}
	dpopKey = key
	return nil
}
