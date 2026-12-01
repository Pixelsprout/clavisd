// Package oauth logs in to a provider and keeps that login fresh. A client never holds a real token.
package oauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// Providers maps the name on the command line to its provider. Each provider has its own file.
var Providers = map[string]Provider{"anthropic": Anthropic, "openai": OpenAI}

// Provider is one OAuth service that Clavis can log in to.
type Provider struct {
	ClientID       string   // public client ID of the tool that the login is for
	AuthorizeURL   string   // page where the user approves the login
	TokenURL       string   // trades a code or a refresh token for tokens
	RedirectURL    string   // page that the browser lands on after the approval
	Scopes         []string // what the login may do
	Hosts          []string // API hosts that receive the access token
	IsFormExchange bool     // the code exchange is a form; a refresh is always JSON

	// Setup returns the commands that give the stub to the tool. The client reaches the provider with the real login.
	Setup func(ctx context.Context, client *http.Client, stub string, login Login) (string, error)
}

// Login is what a provider returns. Clavis stores it sealed, as the value of one secret.
type Login struct {
	AccessToken  string         `json:"access_token"`       // what the proxy puts in place of the stub
	RefreshToken string         `json:"refresh_token"`      // gets the next access token
	IDToken      string         `json:"id_token,omitempty"` // who logged in; only some providers send it
	ExpiresAt    time.Time      `json:"expires_at"`         // when the access token stops working
	MCP          *oauth2.Config `json:"mcp,omitempty"`      // SDK refresh settings, sealed with the tokens
	GitHub       *GitHubApp     `json:"github,omitempty"`   // device-flow settings, sealed with the tokens
}

// StubTokens returns the login with the stub in place of every real token. A JWT keeps its claims, so a client can read them.
func (l Login) StubTokens(stub string) Login {
	// A token that is not a JWT is secret as a whole, so the stub replaces all of it.
	stubbed := Login{AccessToken: stub, RefreshToken: stub, ExpiresAt: l.ExpiresAt}
	if readable, isJWT := trimSignature(l.AccessToken); isJWT {
		stubbed.AccessToken = readable + "." + stub
	}
	if readable, isJWT := trimSignature(l.IDToken); isJWT {
		stubbed.IDToken = readable + ".removed"
	}
	return stubbed
}

// trimSignature returns the header and claims of a JWT, without its signature. It reports false for any other token.
func trimSignature(token string) (string, bool) {
	var claims map[string]any
	if err := parseJWT(token, &claims); err != nil {
		return "", false // the claims do not parse, so this is not a JWT
	}
	parts := strings.Split(token, ".")
	return parts[0] + "." + parts[1], true
}

// LoginURL returns the page that the user opens to approve the login. Only the hash of verifier leaves the host.
func (p Provider) LoginURL(state, verifier string) (string, error) {
	u, err := url.Parse(p.AuthorizeURL)
	if err != nil {
		return "", fmt.Errorf("parse authorize URL: %w", err)
	}
	challenge := sha256.Sum256([]byte(verifier))
	query := u.Query()
	query.Set("client_id", p.ClientID)
	query.Set("response_type", "code")
	query.Set("redirect_uri", p.RedirectURL)
	query.Set("scope", strings.Join(p.Scopes, " "))
	query.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	query.Set("code_challenge_method", "S256")
	query.Set("state", state)
	u.RawQuery = query.Encode()
	return u.String(), nil
}

// ExchangeCode trades the code from the login page for a login.
func (p Provider) ExchangeCode(ctx context.Context, client *http.Client, code, state, verifier string) (Login, error) {
	login, err := p.requestTokens(ctx, client, p.IsFormExchange, map[string]string{
		"grant_type":    "authorization_code",
		"code":          code,
		"state":         state,
		"code_verifier": verifier,
		"redirect_uri":  p.RedirectURL,
		"client_id":     p.ClientID,
	})
	if err != nil {
		return Login{}, fmt.Errorf("exchange code: %w", err)
	}
	return login, nil
}

// Refresh gets a new access token for a login. The provider may replace the refresh token too.
func (p Provider) Refresh(ctx context.Context, client *http.Client, login Login) (Login, error) {
	next, err := p.requestTokens(ctx, client, false, map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": login.RefreshToken,
		"scope":         strings.Join(p.Scopes, " "),
		"client_id":     p.ClientID,
	})
	if err != nil {
		return Login{}, fmt.Errorf("refresh token: %w", err)
	}
	// A provider sends only the tokens that it replaced.
	if next.RefreshToken == "" {
		next.RefreshToken = login.RefreshToken
	}
	if next.IDToken == "" {
		next.IDToken = login.IDToken
	}
	return next, nil
}

// requestTokens posts fields to the token URL, as a form or as JSON, and reads a login from the answer.
func (p Provider) requestTokens(ctx context.Context, client *http.Client, isForm bool, fields map[string]string) (_ Login, err error) {
	contentType := "application/json"
	body, err := json.Marshal(fields)
	if err != nil {
		return Login{}, fmt.Errorf("encode token request: %w", err)
	}
	if isForm {
		form := url.Values{}
		for name, value := range fields {
			form.Set(name, value)
		}
		contentType = "application/x-www-form-urlencoded"
		body = []byte(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, bytes.NewReader(body))
	if err != nil {
		return Login{}, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		return Login{}, fmt.Errorf("send token request: %w", err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Login{}, fmt.Errorf("read token answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		// An error answer holds no token, so it is safe to show.
		return Login{}, fmt.Errorf("token URL answered %s: %.300s", resp.Status, answer)
	}
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.Unmarshal(answer, &tokens); err != nil {
		return Login{}, fmt.Errorf("parse token answer: %w", err)
	}
	if tokens.AccessToken == "" {
		return Login{}, errors.New("token answer has no access token")
	}
	login := Login{AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken, IDToken: tokens.IDToken}
	login.ExpiresAt = time.Now().Add(time.Duration(tokens.ExpiresIn) * time.Second)
	if tokens.ExpiresIn <= 0 {
		// Without expires_in, the access token must be a JWT that states its own expiry.
		var claims struct {
			Expiry int64 `json:"exp"`
		}
		if err := parseJWT(tokens.AccessToken, &claims); err != nil {
			return Login{}, fmt.Errorf("find expiry of access token: %w", err)
		}
		if claims.Expiry == 0 {
			return Login{}, errors.New("token answer has no expiry")
		}
		login.ExpiresAt = time.Unix(claims.Expiry, 0)
	}
	return login, nil
}

// parseJWT reads the claims of a JWT into claims. It does not check the signature: the provider sent the token.
func parseJWT(token string, claims any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decode JWT claims: %w", err)
	}
	if err := json.Unmarshal(payload, claims); err != nil {
		return fmt.Errorf("parse JWT claims: %w", err)
	}
	return nil
}
