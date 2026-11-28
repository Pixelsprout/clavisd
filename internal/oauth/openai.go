package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// OpenAI is the login of a ChatGPT subscription, done the way Codex 0.169 does it.
var OpenAI = Provider{
	ClientID:       "app_EMoamEEZ73f0CkXaXp7hrann",
	AuthorizeURL:   "https://auth.openai.com/oauth/authorize?id_token_add_organizations=true&codex_cli_simplified_flow=true&originator=codex_cli_rs",
	TokenURL:       "https://auth.openai.com/oauth/token",
	RedirectURL:    "http://localhost:1455/auth/callback",
	Scopes:         []string{"openid", "profile", "email", "offline_access", "api.connectors.read", "api.connectors.invoke"},
	Hosts:          []string{"chatgpt.com", "api.openai.com"},
	IsFormExchange: true,
	Setup:          codexLoginFile,
}

// codexLoginFile returns the command that writes the login file of Codex. Codex reads the claims of its tokens from it.
func codexLoginFile(_ context.Context, _ *http.Client, stub string, login Login) (string, error) {
	var claims struct {
		Auth struct {
			AccountID string `json:"chatgpt_account_id"`
		} `json:"https://api.openai.com/auth"`
	}
	if err := parseJWT(login.IDToken, &claims); err != nil {
		return "", fmt.Errorf("read ID token: %w", err)
	}
	if claims.Auth.AccountID == "" {
		return "", errors.New("the ID token names no ChatGPT account")
	}
	stubbed := login.StubTokens(stub)
	file, err := json.MarshalIndent(map[string]any{
		"auth_mode":      "chatgpt",
		"OPENAI_API_KEY": nil,
		"tokens": map[string]string{
			"id_token":      stubbed.IDToken,
			"access_token":  stubbed.AccessToken,
			"refresh_token": stubbed.RefreshToken,
			"account_id":    claims.Auth.AccountID,
		},
		// A recent time stops Codex from a refresh at its first start.
		"last_refresh": time.Now().UTC().Format(time.RFC3339Nano),
	}, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode login file: %w", err)
	}
	return "mkdir -p ~/.codex && cat > ~/.codex/auth.json <<'EOF'\n" + string(file) + "\nEOF", nil
}
