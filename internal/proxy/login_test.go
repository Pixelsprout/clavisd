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

	"golang.org/x/oauth2"

	"github.com/reznik99/clavisd/internal/oauth"
	"github.com/reznik99/clavisd/internal/prompt"
	"github.com/reznik99/clavisd/internal/store"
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
	if f.stub, err = f.proxy.Store.AddSecretOAuth(ctx, "acme", acme.Hosts, expired); err != nil {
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
	login, err := decryptLogin(sec, f.proxy.Store.Vault())
	if err != nil || login.RefreshToken != "refresh-1" || time.Until(login.ExpiresAt) < 50*time.Minute {
		t.Fatalf("stored login has refresh token %q and expiry %v, %v", login.RefreshToken, login.ExpiresAt, err)
	}
}

func TestMCPRefreshAfterRestart(t *testing.T) {
	f := newFixture(t, prompt.AllowSession)
	var refreshes atomic.Int64
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := refreshes.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		wantRefresh := "refresh-1"
		if n == 2 {
			wantRefresh = "refresh-2"
		}
		if r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != wantRefresh || r.PostForm.Get("client_id") != "registered-client" {
			t.Errorf("refresh form = %v", r.PostForm)
		}
		f.proxy.Store.SetVault(nil) // auto-lock while the provider is rotating the token
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"access_token":"new-mcp-access","refresh_token":"refresh-2","expires_in":3600}`); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(provider.Close)
	login := oauth.Login{
		AccessToken: "expired-access", RefreshToken: "refresh-1", ExpiresAt: time.Now().Add(-time.Minute),
		MCP: &oauth2.Config{ClientID: "registered-client", Endpoint: oauth2.Endpoint{TokenURL: provider.URL, AuthStyle: oauth2.AuthStyleInParams}},
	}
	encoded, _ := json.Marshal(login)
	var err error
	f.stub, err = f.proxy.Store.AddSecretOAuth(t.Context(), "mcp", []string{f.bound.Listener.Addr().String()}, encoded)
	if err != nil {
		t.Fatal(err)
	}
	originalStub := f.stub
	v := f.proxy.Store.Vault()
	if err := f.proxy.Store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	})
	// No provider registry and no retained refresh state survive the restart.
	reopened.SetVault(v)
	f.proxy = &Proxy{Store: reopened, Approve: f.proxy.Approve, Transport: f.proxy.Transport}
	f.serve(t)
	for range 2 {
		if status := f.get(t, f.bound.URL+"/mcp", false); status != http.StatusOK {
			t.Fatalf("status = %d", status)
		}
		if reopened.Vault() != nil {
			t.Fatal("refresh reopened the vault")
		}
		reopened.SetVault(v)
		sec, err := reopened.GetSecretByName(t.Context(), "mcp")
		if err != nil || sec.Stub != originalStub {
			t.Fatalf("secret = %+v, %v", sec, err)
		}
		stored, err := decryptLogin(sec, reopened.Vault())
		if err != nil || stored.MCP == nil || stored.MCP.Endpoint.TokenURL != provider.URL || stored.RefreshToken != "refresh-2" {
			t.Fatalf("stored login = %+v, %v", stored, err)
		}
		// Expire the saved token to prove the second refresh uses the rotated token and saved metadata.
		stored.ExpiresAt = time.Now().Add(-time.Minute)
		encoded, _ := json.Marshal(stored)
		if _, err := reopened.AddSecretOAuth(t.Context(), "mcp", sec.Hosts, encoded); err != nil {
			t.Fatal(err)
		}
	}
	if refreshes.Load() != 2 || !slices.Equal(f.bound.received(), []string{"Bearer new-mcp-access", "Bearer new-mcp-access"}) {
		t.Fatalf("refreshes = %d, API received %v", refreshes.Load(), f.bound.received())
	}
}

func TestOAuthExpiryAndIsolation(t *testing.T) {
	for _, name := range []string{"anthropic", "openai", "mcp"} {
		for _, scenario := range []string{"no-expiry", "no-expiry-refresh", "no-refresh-valid", "no-refresh-expired", "refresh-rejected", "refresh-redirect", "denied", "other-host"} {
			// Redirect rejection belongs to the MCP transport, not the shared expiry rules.
			if name != "mcp" && scenario == "refresh-redirect" {
				continue
			}
			t.Run(name+"/"+scenario, func(t *testing.T) {
				decision := prompt.AllowOnce
				if scenario == "denied" {
					decision = prompt.Deny
				}
				f := newFixture(t, decision)
				var refreshes atomic.Int64
				provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					refreshes.Add(1)
					if scenario == "refresh-redirect" {
						http.Redirect(w, r, f.bound.URL, http.StatusTemporaryRedirect)
						return
					}
					w.WriteHeader(http.StatusUnauthorized)
				}))
				t.Cleanup(provider.Close)
				login := oauth.Login{AccessToken: "test-access", ExpiresAt: time.Now().Add(-time.Minute)}
				if name == "mcp" {
					login.MCP = &oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{TokenURL: provider.URL, AuthStyle: oauth2.AuthStyleInParams}}
				} else {
					agent := oauth.Providers[name]
					agent.TokenURL = provider.URL + "/token"
					f.proxy.Providers = map[string]oauth.Provider{name: agent}
				}
				switch scenario {
				case "no-expiry", "no-expiry-refresh":
					login.ExpiresAt = time.Time{}
					if scenario == "no-expiry-refresh" {
						login.RefreshToken = "refresh"
					}
				case "no-refresh-valid":
					login.ExpiresAt = time.Now().Add(time.Minute)
				case "refresh-rejected", "refresh-redirect", "denied", "other-host":
					login.RefreshToken = "refresh"
				}
				encoded, _ := json.Marshal(login)
				var err error
				f.stub, err = f.proxy.Store.AddSecretOAuth(t.Context(), name, []string{f.bound.Listener.Addr().String()}, encoded)
				if err != nil {
					t.Fatal(err)
				}
				target := f.bound
				if scenario == "other-host" {
					target = newUpstream(t)
				}
				status := f.get(t, target.URL, false)
				switch scenario {
				case "no-expiry", "no-expiry-refresh", "no-refresh-valid":
					if status != http.StatusOK || !slices.Equal(target.received(), []string{"Bearer test-access"}) {
						t.Fatalf("status = %d; received %v", status, target.received())
					}
				case "other-host":
					if status != http.StatusOK || !slices.Equal(target.received(), []string{"Bearer " + f.stub}) || f.asked != 0 {
						t.Fatalf("status = %d; received %v; prompts = %d", status, target.received(), f.asked)
					}
				default:
					wantStatus := http.StatusInternalServerError
					if scenario == "denied" {
						wantStatus = http.StatusForbidden
					}
					if status != wantStatus || len(target.received()) != 0 {
						t.Fatalf("status = %d; received %v", status, target.received())
					}
				}
				// Agent requests to the token endpoint use the same expiry rules as API requests.
				if name != "mcp" && (login.ExpiresAt.IsZero() || login.RefreshToken == "") {
					body := strings.NewReader(`{"grant_type":"refresh_token","refresh_token":"` + f.stub + `"}`)
					req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, provider.URL+"/token", body)
					if err != nil {
						t.Fatal(err)
					}
					resp, err := f.client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					answer, readErr := io.ReadAll(resp.Body)
					if err := resp.Body.Close(); err != nil {
						t.Fatal(err)
					}
					if readErr != nil {
						t.Fatal(readErr)
					}
					if resp.StatusCode != status {
						t.Fatalf("token endpoint status = %d, API status = %d", resp.StatusCode, status)
					}
					if resp.StatusCode == http.StatusOK {
						var stubbed oauth.Login
						if err := json.Unmarshal(answer, &stubbed); err != nil || stubbed.AccessToken != f.stub {
							t.Fatalf("token endpoint did not return the stub: %s, %v", answer, err)
						}
					}
				}
				wantRefreshes := int64(0)
				if scenario == "refresh-rejected" || scenario == "refresh-redirect" {
					wantRefreshes = 1
				}
				if refreshes.Load() != wantRefreshes {
					t.Fatalf("refreshes = %d, want %d", refreshes.Load(), wantRefreshes)
				}
			})
		}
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
	stub, err := f.proxy.Store.AddSecretOAuth(ctx, "acme", acme.Hosts, login)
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
