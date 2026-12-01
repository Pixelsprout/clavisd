package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/reznik99/clavisd/internal/oauth"
	"github.com/reznik99/clavisd/internal/store"
	"github.com/reznik99/clavisd/internal/vault"
)

const (
	refreshMargin  = 5 * time.Minute // how long before its expiry an access token is replaced
	maxRefreshBody = 64 << 10        // far above the size of a real token request
)

// interceptTokenRefresh answers a token refresh from a client with stub tokens as JSON, so the refresh never
// reaches the provider. It returns nil if req is not a token refresh.
func (p *Proxy) interceptTokenRefresh(req *http.Request) ([]byte, error) {
	// The size is checked before the body is read, so a long body is never read.
	if req.Method != http.MethodPost || req.URL.Scheme != "https" || req.ContentLength <= 0 || req.ContentLength > maxRefreshBody {
		return nil, nil
	}
	tokenURL := "https://" + store.HostOf(req.URL) + req.URL.Path
	for name, provider := range p.Providers {
		if provider.TokenURL != tokenURL {
			continue
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, fmt.Errorf("read token request: %w", err)
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		// A token request without the stub of this login is not answered. It goes to the provider as it is.
		stub := string(store.StubPattern.Find(body))
		sec, err := p.Store.GetSecretByStub(req.Context(), stub)
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("load login: %w", err)
		}
		if sec.Kind != store.KindOAuth || sec.Name != name {
			return nil, nil
		}
		login, err := p.getValidLogin(req.Context(), sec)
		if err != nil {
			return nil, fmt.Errorf("read login %s: %w", name, err)
		}
		answer, err := json.Marshal(login.StubTokens(sec.Stub))
		if err != nil {
			return nil, fmt.Errorf("encode stub tokens: %w", err)
		}
		slog.Info("Token refresh intercepted", "login", name)
		return answer, nil
	}
	return nil, nil
}

// getValidLogin returns the login of an OAuth secret, refreshed first if its access token is about to expire.
func (p *Proxy) getValidLogin(ctx context.Context, sec store.Secret) (oauth.Login, error) {
	login, err := decryptLogin(sec, p.Store.Vault())
	if err != nil {
		return oauth.Login{}, fmt.Errorf("read login: %w", err)
	}
	if needsRefresh(login) {
		if login, err = p.refreshLogin(ctx, sec.Name); err != nil {
			return oauth.Login{}, fmt.Errorf("refresh login: %w", err)
		}
	}
	return login, nil
}

// needsRefresh reports whether a token has expired or can be refreshed before expiry.
func needsRefresh(login oauth.Login) bool {
	if login.ExpiresAt.IsZero() {
		return false // the service did not advertise an expiry
	}
	if login.RefreshToken == "" {
		return !time.Now().Before(login.ExpiresAt)
	}
	return time.Until(login.ExpiresAt) < refreshMargin
}

// decryptLogin decrypts the login that an OAuth secret holds.
func decryptLogin(sec store.Secret, v *vault.Vault) (oauth.Login, error) {
	value, err := sec.Decrypt(v)
	if err != nil {
		return oauth.Login{}, fmt.Errorf("decrypt login: %w", err)
	}
	var login oauth.Login
	if err := json.Unmarshal(value, &login); err != nil {
		return oauth.Login{}, fmt.Errorf("decode login: %w", err)
	}
	return login, nil
}

// refreshLogin gets a new access token from the provider and stores the new login.
func (p *Proxy) refreshLogin(ctx context.Context, name string) (oauth.Login, error) {
	// One at a time: a second refresh with the same refresh token would fail.
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	sec, err := p.Store.GetSecretByName(ctx, name)
	if err != nil {
		return oauth.Login{}, fmt.Errorf("load login: %w", err)
	}
	// Keep the vault that opened the login so a lock during refresh cannot discard the rotated token.
	v := p.Store.Vault()
	login, err := decryptLogin(sec, v)
	if err != nil {
		return oauth.Login{}, fmt.Errorf("read login: %w", err)
	}
	// The request that held the lock before this one may have refreshed the login already.
	if !needsRefresh(login) {
		return login, nil
	}
	if login.RefreshToken == "" {
		return oauth.Login{}, errors.New("login expired; run login again")
	}
	provider, ok := p.Providers[name]
	if login.MCP == nil && login.GitHub == nil && !ok {
		return oauth.Login{}, errors.New("no provider has this name")
	}

	// A client that hangs up must not lose a refresh token that the provider has already replaced.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	client := &http.Client{Transport: p.Transport}
	switch {
	case login.MCP != nil:
		login, err = login.RefreshMCP(ctx, client)
	case login.GitHub != nil:
		login, err = login.GitHub.Refresh(ctx, client, login)
	default:
		login, err = provider.Refresh(ctx, client, login)
	}
	if err != nil {
		return oauth.Login{}, fmt.Errorf("ask provider: %w", err)
	}
	value, err := json.Marshal(login)
	if err != nil {
		return oauth.Login{}, fmt.Errorf("encode login: %w", err)
	}
	if _, err := p.Store.UpdateOAuth(ctx, sec, value, v); err != nil {
		return oauth.Login{}, fmt.Errorf("store login: %w", err)
	}
	slog.Info("Login refreshed", "login", name, "expires", login.ExpiresAt.Format(time.RFC3339))
	return login, nil
}
