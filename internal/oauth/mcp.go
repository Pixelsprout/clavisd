package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"
)

const MCPRedirectURL = "http://localhost:8178/callback"

// AuthorizeMCP gets credentials through the SDK's discovery, registration, and OAuth flow.
// The caller supplies browser input through readCallback and stores the returned credentials.
func AuthorizeMCP(ctx context.Context, client *http.Client, address, scope string, readCallback auth.AuthorizationCodeFetcher) (Login, error) {
	var login Login
	client = mcpHTTPClient(client)
	handler, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		Client:                   client,
		RedirectURL:              MCPRedirectURL,
		AuthorizationCodeFetcher: readCallback,
		RequestRefreshToken:      true,
		DynamicClientRegistrationConfig: &auth.DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{
				ClientName:              "Clavis",
				RedirectURIs:            []string{MCPRedirectURL},
				GrantTypes:              []string{"authorization_code", "refresh_token"},
				ResponseTypes:           []string{"code"},
				TokenEndpointAuthMethod: "none",
			},
		},
		ScopeFilter: func(discovered []string) []string {
			if scope != "" {
				return strings.Fields(scope)
			}
			return discovered
		},
		NewTokenSource: func(_ context.Context, config *oauth2.Config, token *oauth2.Token) (oauth2.TokenSource, error) {
			login = Login{
				AccessToken:  token.AccessToken,
				RefreshToken: token.RefreshToken,
				ExpiresAt:    token.Expiry,
				MCP:          config,
			}
			// The proxy owns refresh and persistence after login finishes.
			return oauth2.StaticTokenSource(token), nil
		},
	})
	if err != nil {
		return Login{}, fmt.Errorf("configure MCP authorization: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return Login{}, fmt.Errorf("create MCP request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return Login{}, fmt.Errorf("contact MCP server: %w", err)
	}
	// Discovery uses the headers. Do not leave a possible SSE response open.
	if err := resp.Body.Close(); err != nil {
		return Login{}, fmt.Errorf("close MCP response: %w", err)
	}
	resp.Body = http.NoBody
	if err := handler.Authorize(ctx, req, resp); err != nil {
		return Login{}, mcpError(err)
	}
	if login.MCP == nil {
		return Login{}, errors.New("MCP server did not start OAuth authorization")
	}
	return login, nil
}

// RefreshMCP uses the same OAuth library as the SDK. The caller saves rotated tokens.
func (l Login) RefreshMCP(ctx context.Context, client *http.Client) (Login, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, mcpHTTPClient(client))
	// No access token forces a refresh when the proxy's expiry margin is reached.
	next, err := l.MCP.TokenSource(ctx, &oauth2.Token{RefreshToken: l.RefreshToken}).Token()
	if err != nil {
		return Login{}, mcpError(err)
	}
	l.AccessToken, l.RefreshToken, l.ExpiresAt = next.AccessToken, next.RefreshToken, next.Expiry
	return l, nil
}

// Do not forward OAuth credentials to a redirect destination.
func mcpHTTPClient(client *http.Client) *http.Client {
	copy := *client
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &copy
}

// Token endpoint errors can echo credentials. Keep their bodies out of logs and CLI output.
func mcpError(err error) error {
	if tokenError, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
		return fmt.Errorf("MCP token request failed (%s); run login again if authorization expired", tokenError.Response.Status)
	}
	return err
}
