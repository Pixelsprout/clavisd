package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"clavisd/internal/oauth"
	"clavisd/internal/store"
)

// refreshMargin is how long before its expiry an access token is replaced.
const refreshMargin = 5 * time.Minute

// readLogin decrypts the login that an OAuth secret holds.
func (p *Proxy) readLogin(sec store.Secret) (oauth.Login, error) {
	value, err := sec.Decrypt(p.DBEK)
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
	p.refresh.Lock()
	defer p.refresh.Unlock()
	sec, err := p.Store.GetSecretByName(ctx, name)
	if err != nil {
		return oauth.Login{}, fmt.Errorf("load login: %w", err)
	}
	login, err := p.readLogin(sec)
	if err != nil {
		return oauth.Login{}, fmt.Errorf("read login: %w", err)
	}
	// The request that held the lock before this one may have refreshed the login already.
	if time.Until(login.ExpiresAt) >= refreshMargin {
		return login, nil
	}
	provider, ok := p.Providers[name]
	if !ok {
		return oauth.Login{}, errors.New("no provider has this name")
	}

	// A VM that hangs up must not lose a refresh token that the provider has already replaced.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	client := http.DefaultClient
	if p.Transport != nil {
		client = &http.Client{Transport: p.Transport}
	}
	login, err = provider.Refresh(ctx, client, login)
	if err != nil {
		return oauth.Login{}, fmt.Errorf("ask provider: %w", err)
	}
	value, err := json.Marshal(login)
	if err != nil {
		return oauth.Login{}, fmt.Errorf("encode login: %w", err)
	}
	if _, err := p.Store.AddSecretOAuth(ctx, p.DBEK, name, provider.Hosts, value); err != nil {
		return oauth.Login{}, fmt.Errorf("store login: %w", err)
	}
	slog.Info("Login refreshed", "login", name, "expires", login.ExpiresAt.Format(time.RFC3339))
	return login, nil
}
