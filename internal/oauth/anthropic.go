package oauth

// Anthropic is the login of a Claude subscription, done the way Claude Code 2.1.329 does it.
var Anthropic = Provider{
	ClientID:     "9d1c250a-e61b-44d9-88ed-5944d1962f5e",
	AuthorizeURL: "https://claude.com/cai/oauth/authorize?code=true",
	TokenURL:     "https://platform.claude.com/v1/oauth/token",
	RedirectURL:  "https://platform.claude.com/oauth/code/callback",
	Scopes: []string{
		"user:profile", "user:inference", "user:sessions:claude_code", "user:mcp_servers", "user:file_upload", "user:plugins",
	},
	Hosts: []string{"api.anthropic.com", "mcp-proxy.anthropic.com"},
	// Claude Code takes the stub from its environment.
	Setup: func(stub string, _ Login) (string, error) {
		return "export CLAUDE_CODE_OAUTH_TOKEN=" + stub, nil
	},
}
