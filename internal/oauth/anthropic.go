package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// anthropicScopes is what Claude Code asks for, the login file repeats them.
var anthropicScopes = []string{
	"user:profile", "user:inference", "user:sessions:claude_code", "user:mcp_servers", "user:file_upload", "user:plugins",
}

// anthropicProfileURL says who logged in. Claude Code reads the plan and the rate limit tier from it after its
// own login and keeps both in the login file.
const anthropicProfileURL = "https://api.anthropic.com/api/oauth/profile"

// plans maps the organization type in the profile to the subscriptionType Claude Code keeps.
var plans = map[string]string{"claude_max": "max", "claude_pro": "pro", "claude_team": "team", "claude_enterprise": "enterprise"}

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
// stops Claude Code from refreshing; the proxy refreshes the real login. The plan only sets a label and some
// limits in Claude Code, so the login goes ahead without it.
func claudeCredentialsFile(ctx context.Context, client *http.Client, stub string, login Login) (string, error) {
	stubbed := login.StubTokens(stub)
	expiry := time.Now().AddDate(10, 0, 0).UnixMilli()
	fields := map[string]any{
		"accessToken":           stubbed.AccessToken,
		"refreshToken":          stubbed.RefreshToken,
		"expiresAt":             expiry,
		"refreshTokenExpiresAt": expiry,
		"scopes":                anthropicScopes,
	}
	if plan, tier, err := anthropicPlan(ctx, client, login.AccessToken); err != nil {
		slog.Warn("Plan not read, Claude Code shows the login as Claude API", "error", err)
	} else {
		fields["subscriptionType"], fields["rateLimitTier"] = plan, tier
	}
	file, err := json.MarshalIndent(map[string]any{"claudeAiOauth": fields}, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode login file: %w", err)
	}
	// 0600, as Claude Code writes it.
	return "mkdir -p ~/.claude && cat > ~/.claude/.credentials.json <<'EOF'\n" + string(file) +
		"\nEOF\nchmod 600 ~/.claude/.credentials.json", nil
}

// anthropicPlan reads the plan and the rate limit tier of a login from the profile endpoint.
func anthropicPlan(ctx context.Context, client *http.Client, accessToken string) (plan, tier string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, anthropicProfileURL, nil)
	if err != nil {
		return "", "", fmt.Errorf("build profile request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("send profile request: %w", err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("profile URL answered %s", resp.Status)
	}
	var profile struct {
		Organization struct {
			Type          string `json:"organization_type"`
			RateLimitTier string `json:"rate_limit_tier"`
		} `json:"organization"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&profile); err != nil {
		return "", "", fmt.Errorf("parse profile: %w", err)
	}
	plan, ok := plans[profile.Organization.Type]
	if !ok {
		return "", "", fmt.Errorf("unknown organization type %q", profile.Organization.Type)
	}
	return plan, profile.Organization.RateLimitTier, nil
}
