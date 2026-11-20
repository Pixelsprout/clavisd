package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"clavisd/internal/oauth"
	"clavisd/internal/prompt"
)

func TestExpiredLoginIsRefreshedOnce(t *testing.T) {
	f := newFixture(t, prompt.AllowSession)
	ctx := t.Context()

	// The provider answers a refresh with a new access token, and keeps the refresh token as it is.
	var refreshes atomic.Int64
	var request map[string]string
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refreshes.Add(1) == 1 {
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
		}
		if _, err := w.Write([]byte(`{"access_token":"new-access","expires_in":3600}`)); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(provider.Close)
	host := f.bound.Listener.Addr().String()
	acme := oauth.Provider{ClientID: "client", TokenURL: provider.URL, Hosts: []string{host}}
	f.proxy.Providers = map[string]oauth.Provider{"acme": acme}

	expired, err := json.Marshal(oauth.Login{AccessToken: "old-access", RefreshToken: "refresh-1", ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if f.stub, err = f.proxy.Store.AddSecretOAuth(ctx, f.proxy.DBEK, "acme", acme.Hosts, expired); err != nil {
		t.Fatal(err)
	}

	var clients sync.WaitGroup
	for range 5 {
		clients.Go(func() {
			if status := f.get(t, f.bound.URL, false); status != http.StatusOK {
				t.Errorf("status = %d", status)
			}
		})
	}
	clients.Wait()

	if got := refreshes.Load(); got != 1 {
		t.Fatalf("the provider got %d refresh requests, want 1", got)
	}
	if request["grant_type"] != "refresh_token" || request["refresh_token"] != "refresh-1" || request["client_id"] != "client" {
		t.Fatalf("refresh request = %v", request)
	}
	received := f.bound.received()
	if len(received) != 5 || slices.ContainsFunc(received, func(bearer string) bool { return bearer != "Bearer new-access" }) {
		t.Fatalf("upstream received %q", received)
	}
	sec, err := f.proxy.Store.GetSecretByName(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	login, err := f.proxy.readLogin(sec)
	if err != nil || login.RefreshToken != "refresh-1" || time.Until(login.ExpiresAt) < 50*time.Minute {
		t.Fatalf("stored login has refresh token %q and expiry %v, %v", login.RefreshToken, login.ExpiresAt, err)
	}
}
