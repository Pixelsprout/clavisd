package oauth

import (
	"encoding/json"
	"fmt"
	"time"
)

// anthropicScopes is what Claude Code asks for, the login file repeats them.
var anthropicScopes = []string{
	"user:profile", "user:inference", "user:sessions:claude_code", "user:mcp_servers", "user:file_upload", "user:plugins",
}

// Anthropic is the login of a Claude subscription, done the way Claude Code 2.1.329 does it.
var Anthropic = Provider{
	ClientID:     "9d1c250a-e61b-44d9-88ed-5944d1962f5e",
	AuthorizeURL: "https://claude.com/cai/oauth/authorize?code=true",
	TokenURL:     "https://platform.claude.com/v1/oauth/token",
	RedirectURL:  "https://platform.claude.com/oauth/code/callback",
	Scopes:       anthropicScopes,
	Hosts:        []string{"api.anthropic.com", "mcp-proxy.anthropic.com"},
	Setup:        claudeCredentialsFile,
}

// claudeCredentialsFile returns the command that writes the login file of Claude Code. A file keeps the
// claude.ai features (connectors, Remote Control) that CLAUDE_CODE_OAUTH_TOKEN would drop. The far expiry
// stops Claude Code from refreshing; the proxy refreshes the real login.
func claudeCredentialsFile(stub string, login Login) (string, error) {
	stubbed := login.StubTokens(stub)
	expiry := time.Now().AddDate(10, 0, 0).UnixMilli()
	file, err := json.MarshalIndent(map[string]any{
		"claudeAiOauth": map[string]any{
			"accessToken":           stubbed.AccessToken,
			"refreshToken":          stubbed.RefreshToken,
			"expiresAt":             expiry,
			"refreshTokenExpiresAt": expiry,
			"scopes":                anthropicScopes,
		},
	}, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode login file: %w", err)
	}
	// 0600, as Claude Code writes it.
	return "mkdir -p ~/.claude && cat > ~/.claude/.credentials.json <<'EOF'\n" + string(file) +
		"\nEOF\nchmod 600 ~/.claude/.credentials.json", nil
}
