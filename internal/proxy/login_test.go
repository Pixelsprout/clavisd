package proxy

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/reznik99/clavisd/internal/oauth"
	"github.com/reznik99/clavisd/internal/prompt"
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
	login, err := f.proxy.decryptLogin(sec)
	if err != nil || login.RefreshToken != "refresh-1" || time.Until(login.ExpiresAt) < 50*time.Minute {
		t.Fatalf("stored login has refresh token %q and expiry %v, %v", login.RefreshToken, login.ExpiresAt, err)
	}
}

func TestTokenRefreshIsIntercepted(t *testing.T) {
	f := newFixture(t, prompt.AllowOnce)
	ctx := t.Context()

	// The bound server is the API of the provider and also its token URL.
	host := f.bound.Listener.Addr().String()
	acme := oauth.Provider{TokenURL: f.bound.URL + "/oauth/token", Hosts: []string{host}}
	f.proxy.Providers = map[string]oauth.Provider{"acme": acme}
	encode := base64.RawURLEncoding.EncodeToString
	accessClaims := encode([]byte(`{"alg":"RS256"}`)) + "." + encode([]byte(`{"sub":"user"}`))
	idClaims := encode([]byte(`{"alg":"RS256"}`)) + "." + encode([]byte(`{"email":"user@acme.test"}`))
	realAccess := accessClaims + ".real-signature"
	login, err := json.Marshal(oauth.Login{
		AccessToken: realAccess, RefreshToken: "real-refresh", IDToken: idClaims + ".real-id-signature", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	stub, err := f.proxy.Store.AddSecretOAuth(ctx, f.proxy.DBEK, "acme", acme.Hosts, login)
	if err != nil {
		t.Fatal(err)
	}

	// The tool refreshes with the stub, which is all it holds.
	body := strings.NewReader(`{"grant_type":"refresh_token","refresh_token":"` + stub + `"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, acme.TokenURL, body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	var stubbed oauth.Login
	if err := json.Unmarshal(answer, &stubbed); err != nil {
		t.Fatalf("answer %q: %v", answer, err)
	}
	if strings.Contains(string(answer), "real-") || len(f.bound.received()) != 0 {
		t.Fatalf("answer = %s, and the provider received %q", answer, f.bound.received())
	}
	if stubbed.AccessToken != accessClaims+"."+stub || stubbed.RefreshToken != stub || stubbed.IDToken != idClaims+".removed" {
		t.Fatalf("stub tokens = %+v", stubbed)
	}

	// The API gets the whole real token in place of the stub token.
	f.stub = stubbed.AccessToken
	if status := f.get(t, f.bound.URL, false); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if got := f.bound.received(); len(got) != 1 || got[0] != "Bearer "+realAccess {
		t.Fatalf("API received %q", got)
	}
}
