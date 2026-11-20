// Package oauth logs in to a provider on the host and keeps that login fresh. The VM never holds a real token.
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
)

// Providers maps the name on the command line to its provider. Each provider has its own file.
var Providers = map[string]Provider{"anthropic": Anthropic}

// Provider is one OAuth service that Clavis can log in to.
type Provider struct {
	ClientID     string   // public client ID of the tool that the login is for
	AuthorizeURL string   // page where the user approves the login
	TokenURL     string   // trades a code or a refresh token for tokens
	RedirectURL  string   // page that shows the code to paste
	Scopes       []string // what the login may do
	Hosts        []string // API hosts that receive the access token
	Setup        string   // how to use the stub in the VM; %s is the stub
}

// Login is what a provider returns. Clavis stores it sealed, as the value of one secret.
type Login struct {
	AccessToken  string    `json:"access_token"`  // what the proxy puts in place of the stub
	RefreshToken string    `json:"refresh_token"` // gets the next access token
	ExpiresAt    time.Time `json:"expires_at"`    // when the access token stops working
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

// Exchange trades the code from the login page for a login.
func (p Provider) Exchange(ctx context.Context, client *http.Client, code, state, verifier string) (Login, error) {
	login, err := p.requestTokens(ctx, client, map[string]string{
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
	next, err := p.requestTokens(ctx, client, map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": login.RefreshToken,
		"scope":         strings.Join(p.Scopes, " "),
		"client_id":     p.ClientID,
	})
	if err != nil {
		return Login{}, fmt.Errorf("refresh token: %w", err)
	}
	if next.RefreshToken == "" {
		next.RefreshToken = login.RefreshToken
	}
	return next, nil
}

// requestTokens posts fields to the token URL and reads a login from the answer.
func (p Provider) requestTokens(ctx context.Context, client *http.Client, fields map[string]string) (_ Login, err error) {
	body, err := json.Marshal(fields)
	if err != nil {
		return Login{}, fmt.Errorf("encode token request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, bytes.NewReader(body))
	if err != nil {
		return Login{}, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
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
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.Unmarshal(answer, &tokens); err != nil {
		return Login{}, fmt.Errorf("parse token answer: %w", err)
	}
	if tokens.AccessToken == "" || tokens.ExpiresIn <= 0 {
		return Login{}, errors.New("token answer has no access token or no expiry")
	}
	return Login{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		ExpiresAt:    time.Now().Add(time.Duration(tokens.ExpiresIn) * time.Second),
	}, nil
}
