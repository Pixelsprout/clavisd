package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/reznik99/clavisd/internal/crypto"
	"github.com/reznik99/clavisd/internal/oauth"
	"github.com/reznik99/clavisd/internal/store"
)

func TestSecretLifecycle(t *testing.T) {
	ctx := t.Context()
	passphrase := "correct horse"
	var out bytes.Buffer
	app := App{
		DBPath:     filepath.Join(t.TempDir(), "clavis.db"),
		ReadLine:   func(context.Context, string, bool) ([]byte, error) { return []byte(passphrase), nil },
		ReadSecret: func() ([]byte, error) { return []byte("token\n"), nil },
		Out:        &out,
	}
	if err := app.Init(ctx, "passphrase"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(app.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	app.Store = st

	if err := app.Import(ctx, "github", "api.github.com"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "clavis_stub_github_") {
		t.Fatalf("printed %q, want a stub", out.String())
	}
	out.Reset()
	if err := app.ListSecrets(ctx); err != nil || !strings.Contains(out.String(), "api.github.com") {
		t.Fatalf("ListSecrets printed %q, %v", out.String(), err)
	}
	if err := app.Delete(ctx, "github"); err != nil {
		t.Fatal(err)
	}
	if err := app.Delete(ctx, "github"); err == nil {
		t.Fatal("Delete reported success for a secret that is gone")
	}
	passphrase = "wrong"
	if err := app.Import(ctx, "postman", "api.getpostman.com"); err == nil {
		t.Fatal("Import worked with the wrong passphrase")
	}
}

func TestLoginStoresTheLoginAndPrintsOnlyTheStub(t *testing.T) {
	ctx := t.Context()
	var out bytes.Buffer
	printedLoginURL := captureLoginURL(t)

	// The provider records the token request and answers with real tokens.
	var request map[string]string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if _, err := w.Write([]byte(`{"access_token":"real-access","refresh_token":"real-refresh","expires_in":3600}`)); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(provider.Close)
	acme := oauth.Provider{
		ClientID: "client", AuthorizeURL: "https://auth.acme.test/authorize?code=true", TokenURL: provider.URL,
		RedirectURL: "https://auth.acme.test/callback", Scopes: []string{"read", "write"},
		Hosts: []string{"api.acme.test"},
		Setup: func(_ context.Context, _ *http.Client, stub string, _ oauth.Login) (string, error) {
			return "export ACME_TOKEN=" + stub, nil
		},
	}

	var loginURL *url.URL
	app := App{
		DBPath:    filepath.Join(t.TempDir(), "clavis.db"),
		Providers: map[string]oauth.Provider{"acme": acme},
		Out:       &out,
		ReadLine: func(_ context.Context, label string, isHidden bool) ([]byte, error) {
			if !strings.HasPrefix(label, "Paste") {
				return []byte("correct horse"), nil
			}
			if isHidden {
				t.Error("the pasted code is hidden, so the user cannot see that the paste worked")
			}
			// The user opens the printed page, approves, and pastes the code that the page shows.
			var err error
			if loginURL, err = url.Parse(printedLoginURL()); err != nil {
				return nil, err
			}
			return []byte("the-code#" + loginURL.Query().Get("state") + "\n"), nil
		},
	}
	if err := app.Init(ctx, "passphrase"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(app.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	app.Store = st

	if err := app.Login(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	// The provider checks that the verifier matches the challenge from the login page.
	challenge := sha256.Sum256([]byte(request["code_verifier"]))
	if request["code"] != "the-code" || loginURL.Query().Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) {
		t.Fatalf("token request = %v for login URL %s", request, loginURL)
	}
	if loginURL.Query().Get("code") != "true" || loginURL.Query().Get("scope") != "read write" {
		t.Fatalf("login URL = %s", loginURL)
	}
	if !strings.Contains(out.String(), "export ACME_TOKEN=clavis_stub_acme_") || strings.Contains(out.String(), "real-") {
		t.Fatalf("printed %q", out.String())
	}
	secrets, err := st.ListSecrets(ctx)
	if err != nil || len(secrets) != 1 || secrets[0].Kind != store.KindOAuth || secrets[0].Hosts[0] != "api.acme.test" {
		t.Fatalf("stored %+v, %v", secrets, err)
	}
}

func TestMCPNameUsesConfiguredProviders(t *testing.T) {
	app := App{Providers: map[string]oauth.Provider{"custom": {}}}
	if err := app.LoginMCP(t.Context(), "custom", "https://mcp.example", ""); err == nil || !strings.Contains(err.Error(), "reserved for agent login") {
		t.Fatalf("configured provider name was not reserved: %v", err)
	}
}

func TestMCPLoginStoresConfigurationAndRejectsInvalidCallbacks(t *testing.T) {
	for _, input := range []string{"callback", "paste", "both"} {
		t.Run(input, func(t *testing.T) { testMCPLogin(t, input) })
	}
}

func testMCPLogin(t *testing.T, input string) {
	var out bytes.Buffer
	printedLoginURL := captureLoginURL(t)
	var authorization *url.URL
	callbackCase := "valid"
	exchanges := 0
	client := &http.Client{Transport: mcpTransport(func(r *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, ""
		switch r.URL.Path {
		case "/mcp":
			status = http.StatusUnauthorized
		case "/.well-known/oauth-protected-resource/mcp":
			body = `{"resource":"https://mcp.example/mcp","authorization_servers":["https://auth.example"],"scopes_supported":["read","write"]}`
		case "/.well-known/oauth-authorization-server":
			body = `{"issuer":"https://auth.example","authorization_endpoint":"https://auth.example/authorize","token_endpoint":"https://auth.example/token","registration_endpoint":"https://auth.example/register","code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}`
		case "/register":
			body = `{"client_id":"registered-client","token_endpoint_auth_method":"none"}`
		case "/token":
			exchanges++
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			challenge := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if authorization.Query().Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) || authorization.Query().Get("code_challenge_method") != "S256" {
				t.Fatal("the token request does not match the authorization challenge")
			}
			if r.PostForm.Get("code") != "one-use-code" || r.PostForm.Get("resource") != "https://mcp.example/mcp" || r.PostForm.Get("redirect_uri") != oauth.MCPRedirectURL {
				t.Fatalf("token form = %v", r.PostForm)
			}
			body = `{"access_token":"real-mcp-access","refresh_token":"real-mcp-refresh","expires_in":3600}`
			if callbackCase == "exchange-error" {
				status, body = http.StatusBadRequest, `{"error":"real-mcp-secret-reflected-by-provider"}`
			}
		default:
			t.Fatalf("unexpected request %s", r.URL)
		}
		return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	callbackFor := func(address string) (string, int) {
		var err error
		authorization, err = url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		if authorization.Query().Get("scope") != "read" || authorization.Query().Get("resource") != "https://mcp.example/mcp" {
			t.Fatalf("authorization URL = %s", authorization)
		}
		callback, _ := url.Parse(oauth.MCPRedirectURL)
		query := url.Values{"code": {"one-use-code"}, "state": {authorization.Query().Get("state")}, "iss": {"https://auth.example"}}
		status := http.StatusBadRequest
		switch callbackCase {
		case "wrong-state":
			query.Set("state", "wrong")
		case "missing-state":
			query.Del("state")
		case "wrong-redirect":
			callback.Path = "/wrong"
			status = http.StatusNotFound
		case "wrong-issuer":
			query.Set("iss", "https://other.example")
			status = http.StatusOK
		case "missing-issuer":
			query.Del("iss")
			status = http.StatusOK
		case "missing-code":
			query.Del("code")
		case "duplicate-state", "duplicate-code", "duplicate-iss":
			field := strings.TrimPrefix(callbackCase, "duplicate-")
			query.Add(field, query.Get(field))
		case "duplicate-error":
			query["error"] = []string{"access_denied", "access_denied"}
		case "denied":
			query.Set("error", "access_denied")
		default:
			status = http.StatusOK
		}
		callback.RawQuery = query.Encode()
		return callback.String(), status
	}
	visit := func(address string) {
		if input == "paste" {
			return
		}
		callback, status := callbackFor(address)
		browser := &http.Client{Timeout: 3 * time.Second}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, callback, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		page, readErr := io.ReadAll(resp.Body)
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if readErr != nil || resp.StatusCode != status {
			t.Fatalf("callback status = %d, want %d: %s, %v", resp.StatusCode, status, page, readErr)
		}
		if strings.Contains(string(page), "one-use-code") || strings.Contains(string(page), authorization.Query().Get("state")) {
			t.Fatal("the callback page contains authorization secrets")
		}
		// Invalid callbacks must not consume the login. Cancel the wait after checking their rejection.
		if status != http.StatusOK && callbackCase != "denied" {
			cancel()
		}
	}
	app := App{
		DBPath: filepath.Join(t.TempDir(), "clavis.db"), Out: &out, MCPClient: client, Providers: oauth.Providers,
		ReadLine: func(ctx context.Context, _ string, hidden bool) ([]byte, error) {
			if !hidden {
				visit(printedLoginURL())
				if input == "callback" {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				callback, _ := callbackFor(printedLoginURL())
				if input == "paste" {
					if status, _ := visitCallback(t, http.MethodGet, oauth.MCPRedirectURL+"?code=probe&state=wrong", ""); status != http.StatusBadRequest {
						t.Fatal("callback listener unavailable during paste input")
					}
				}
				return []byte(callback), nil
			}
			return []byte("test passphrase"), nil
		},
	}
	if err := app.Init(t.Context(), "passphrase"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(app.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	app.Store = st
	var originalStub string
	for range 2 {
		out.Reset()
		if err := app.LoginMCP(ctx, "example", "https://mcp.example/mcp", "read"); err != nil {
			t.Fatal(err)
		}
		sec, err := st.GetSecretByName(t.Context(), "example")
		if err != nil || sec.Kind != store.KindOAuth || len(sec.Hosts) != 1 || sec.Hosts[0] != "mcp.example" {
			t.Fatalf("secret = %+v, %v", sec, err)
		}
		if originalStub != "" && originalStub != sec.Stub {
			t.Fatal("repeated login changed the stub")
		}
		originalStub = sec.Stub
		_, dbek, err := app.unlock(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		sealedValue, err := sec.Decrypt(dbek)
		if err != nil {
			t.Fatal(err)
		}
		var login oauth.Login
		if err := json.Unmarshal(sealedValue, &login); err != nil || login.MCP == nil || login.MCP.ClientID != "registered-client" || login.AccessToken != "real-mcp-access" {
			t.Fatalf("stored login = %+v, %v", login, err)
		}
		if strings.Contains(out.String(), "real-mcp-") || strings.Count(out.String(), sec.Stub) != 3 {
			t.Fatalf("setup output: %s", out.String())
		}
		for _, want := range []string{"claude mcp add", "[mcp_servers.example]", `"oauth":false`, "http_headers"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("setup output lacks %q", want)
			}
		}
	}
	if input == "both" {
		input = "callback"
	}
	for _, invalid := range []string{
		"wrong-state", "missing-state", "wrong-redirect", "wrong-issuer", "missing-issuer", "missing-code", "denied",
		"duplicate-state", "duplicate-code", "duplicate-iss", "duplicate-error",
	} {
		t.Run(invalid, func(t *testing.T) {
			out.Reset()
			ctx, cancel = context.WithCancel(t.Context())
			defer cancel()
			callbackCase = invalid
			if err := app.LoginMCP(ctx, "example", "https://mcp.example/mcp", "read"); err == nil {
				t.Fatal("accepted invalid callback")
			}
			if exchanges != 2 {
				t.Fatal("exchanged an invalid callback")
			}
		})
	}
	out.Reset()
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	callbackCase = "exchange-error"
	if err := app.LoginMCP(ctx, "example", "https://mcp.example/mcp", "read"); err == nil || strings.Contains(err.Error(), "real-mcp-") {
		t.Fatalf("token error was not safely reported: %v", err)
	}
	if err := app.LoginMCP(ctx, "anthropic", "https://mcp.example/mcp", ""); err == nil {
		t.Fatal("MCP login accepted an agent provider name")
	}
	_, dbek, err := app.unlock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddSecret(t.Context(), dbek, store.KindStatic, "static", []string{"mcp.example"}, []byte("existing-static")); err != nil {
		t.Fatal(err)
	}
	if err := app.LoginMCP(ctx, "static", "https://mcp.example/mcp", ""); err == nil {
		t.Fatal("MCP login replaced a static secret")
	}
	// SQLite may keep recently written pages in its WAL.
	for _, path := range []string{app.DBPath, app.DBPath + "-wal"} {
		data, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		for _, secret := range []string{"real-mcp-access", "real-mcp-refresh", "registered-client", "https://auth.example/token"} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatalf("database contains plaintext %q", secret)
			}
		}
	}

}

func TestAgentLoginCallbackAndPaste(t *testing.T) {
	for name, configured := range oauth.Providers {
		for _, mode := range []string{"callback", "url", "code", "code-state"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				var out bytes.Buffer
				printedLoginURL := captureLoginURL(t)
				var authorization *url.URL
				idToken := "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"https://api.openai.com/auth":{"chatgpt_account_id":"test-account"}}`)) + ".real-signature"
				provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					fields := map[string]string{}
					if configured.IsFormExchange {
						if err := r.ParseForm(); err != nil {
							t.Error(err)
						}
						for key := range r.PostForm {
							fields[key] = r.PostForm.Get(key)
						}
					} else if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
						t.Error(err)
					}
					challenge := sha256.Sum256([]byte(fields["code_verifier"]))
					if fields["code"] != "browser-code" || fields["redirect_uri"] != authorization.Query().Get("redirect_uri") ||
						base64.RawURLEncoding.EncodeToString(challenge[:]) != authorization.Query().Get("code_challenge") {
						t.Error("the code exchange did not match the browser authorization")
					}
					w.Header().Set("Content-Type", "application/json")
					if err := json.NewEncoder(w).Encode(map[string]any{"access_token": "real-access", "refresh_token": "real-refresh", "id_token": idToken, "expires_in": 3600}); err != nil {
						t.Error(err)
					}
				}))
				t.Cleanup(provider.Close)
				agent := configured
				agent.TokenURL = provider.URL
				agent.RedirectURL = unusedCallbackURL(t) + "/callback"
				// Exercise each provider's setup without contacting Anthropic's profile service.
				agent.Setup = func(ctx context.Context, _ *http.Client, stub string, login oauth.Login) (string, error) {
					client := &http.Client{Transport: mcpTransport(func(*http.Request) (*http.Response, error) {
						return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"organization":{"organization_type":"claude_pro","rate_limit_tier":"default"}}`))}, nil
					})}
					return configured.Setup(ctx, client, stub, login)
				}
				callbackFor := func(address string) string {
					var err error
					authorization, err = url.Parse(address)
					if err != nil {
						t.Fatal(err)
					}
					wantRedirect := agent.RedirectURL
					if authorization.Query().Get("redirect_uri") != wantRedirect {
						t.Fatal("wrong redirect for login mode")
					}
					return wantRedirect + "?" + url.Values{"code": {"browser-code"}, "state": {authorization.Query().Get("state")}}.Encode()
				}
				visit := func(address string) {
					if mode != "callback" {
						return
					}
					callback := callbackFor(address)
					status, page := visitCallback(t, http.MethodGet, callback, "")
					if status != http.StatusOK || !strings.Contains(page, "Authorization received") || strings.Contains(page, "browser-code") {
						t.Fatalf("callback status = %d; page = %s", status, page)
					}
				}
				app := App{
					DBPath: filepath.Join(t.TempDir(), "clavis.db"), Out: &out,
					Providers: map[string]oauth.Provider{name: agent},
					ReadLine: func(ctx context.Context, _ string, hidden bool) ([]byte, error) {
						if hidden {
							return []byte("test passphrase"), nil
						}
						visit(printedLoginURL())
						if mode == "callback" {
							<-ctx.Done()
							return nil, ctx.Err()
						}
						callback := callbackFor(printedLoginURL())
						if status, _ := visitCallback(t, http.MethodGet, agent.RedirectURL+"?code=probe&state=wrong", ""); status != http.StatusBadRequest {
							t.Fatal("callback listener unavailable during paste input")
						}
						if mode == "code" {
							return []byte("browser-code"), nil
						}
						if mode == "code-state" {
							return []byte("browser-code#" + authorization.Query().Get("state")), nil
						}
						return []byte(callback), nil
					},
				}
				if err := app.Init(t.Context(), "passphrase"); err != nil {
					t.Fatal(err)
				}
				st, err := store.Open(app.DBPath)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := st.Close(); err != nil {
						t.Error(err)
					}
				})
				app.Store = st
				if err := app.Login(t.Context(), name); err != nil {
					t.Fatal(err)
				}
				sec, err := st.GetSecretByName(t.Context(), name)
				if err != nil || sec.Kind != store.KindOAuth || !strings.Contains(out.String(), sec.Stub) || strings.Contains(out.String(), "real-") {
					t.Fatalf("login did not store credentials and print only stubs: %v", err)
				}
				_, dbek, err := app.unlock(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				value, err := sec.Decrypt(dbek)
				if err != nil || !bytes.Contains(value, []byte("real-access")) {
					t.Fatalf("stored login = %s, %v", value, err)
				}
				assertCallbackClosed(t, agent.RedirectURL)
			})
		}
	}
}

func TestLoginCallbackRejectsUnrelatedRequests(t *testing.T) {
	redirect := unusedCallbackURL(t) + "/callback"
	app := App{ReadLine: func(ctx context.Context, _ string, _ bool) ([]byte, error) {
		valid := redirect + "?code=browser-code&state=expected"
		for _, request := range []struct {
			method, address, host string
			status                int
		}{
			{http.MethodGet, redirect + "?code=browser-code&state=wrong", "", http.StatusBadRequest},
			{http.MethodGet, redirect + "?code=browser-code", "", http.StatusBadRequest},
			{http.MethodGet, redirect + "?state=expected", "", http.StatusBadRequest},
			{http.MethodGet, valid + "&state=expected", "", http.StatusBadRequest},
			{http.MethodGet, valid + "&code=another", "", http.StatusBadRequest},
			{http.MethodGet, valid + "&bad=%xx", "", http.StatusBadRequest},
			{http.MethodGet, valid, "other.example", http.StatusNotFound},
			{http.MethodGet, redirect + "/wrong?code=browser-code&state=expected", "", http.StatusNotFound},
			{http.MethodPost, valid, "", http.StatusNotFound},
		} {
			if status, _ := visitCallback(t, request.method, request.address, request.host); status != request.status {
				t.Fatalf("callback status = %d, want %d", status, request.status)
			}
		}
		// Rejected requests must leave the listener available for the actual browser redirect.
		if status, page := visitCallback(t, http.MethodGet, valid, ""); status != http.StatusOK || strings.Contains(page, "browser-code") {
			t.Fatalf("valid callback status = %d; page = %s", status, page)
		}
		return waitForLoginCancellation(ctx, "", false)
	}}
	query, err := app.readLoginCallback(t.Context(), "https://auth.example/authorize?state=expected", redirect)
	if err != nil || query.Get("code") != "browser-code" || query.Get("state") != "expected" {
		t.Fatalf("callback = %v, %v", query, err)
	}
	assertCallbackClosed(t, redirect)
}

func TestLoginCallbackStopsBothInputs(t *testing.T) {
	for _, input := range []string{"callback", "paste"} {
		t.Run(input, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			redirect := unusedCallbackURL(t) + "/callback"
			reading, stopped := make(chan struct{}), make(chan struct{})
			paste := make(chan []byte, 1)
			app := App{Out: io.Discard, ReadLine: func(ctx context.Context, _ string, _ bool) ([]byte, error) {
				close(reading)
				defer close(stopped)
				select {
				case answer := <-paste:
					return answer, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}}
			done := make(chan error, 1)
			go func() {
				query, err := app.readLoginCallback(ctx, "https://auth.example/authorize?state=expected", redirect)
				if err == nil && query.Get("code") != "the-code" {
					err = fmt.Errorf("received wrong code: %v", query)
				}
				done <- err
			}()
			select {
			case <-reading:
			case <-ctx.Done():
				t.Fatal("paste input did not start")
			}
			if input == "callback" {
				if status, _ := visitCallback(t, http.MethodGet, redirect+"?code=the-code&state=expected", ""); status != http.StatusOK {
					t.Fatal("callback failed while paste input was waiting")
				}
			} else {
				paste <- []byte("the-code#expected")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			select {
			case <-stopped:
			default:
				t.Fatal("login left the paste reader running")
			}
			assertCallbackClosed(t, redirect)
		})
	}
}

func TestLoginCallbackCancellationAndBusyPort(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		t.Run(fmt.Sprint("timeout=", timeout), func(t *testing.T) {
			redirect := unusedCallbackURL(t) + "/callback"
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			app := App{ReadLine: func(ctx context.Context, label string, hidden bool) ([]byte, error) {
				if !timeout {
					cancel()
				}
				return waitForLoginCancellation(ctx, label, hidden)
			}}
			_, err := app.readLoginCallback(ctx, "https://auth.example/authorize?state=expected", redirect)
			want := context.Canceled
			if timeout {
				want = context.DeadlineExceeded
			}
			if !errors.Is(err, want) {
				t.Fatalf("callback error = %v, want %v", err, want)
			}
			assertCallbackClosed(t, redirect)
		})
	}
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Error(err)
		}
	})
	app := App{ReadLine: func(context.Context, string, bool) ([]byte, error) { return []byte("pasted-code#expected"), nil }}
	query, err := app.readLoginCallback(t.Context(), "https://auth.example/authorize?state=expected", "http://"+listener.Addr().String()+"/callback")
	if err != nil || query.Get("code") != "pasted-code" {
		t.Fatalf("busy port fallback = %v, %v", query, err)
	}
}

func TestMCPSetupQuotesTheServerURL(t *testing.T) {
	address := "https://mcp.example/mcp?label='test'&value=\"x\""
	setup := mcpSetup("example", address, "stub")
	var config struct {
		MCP struct {
			Servers map[string]struct{ URL string } `json:"servers"`
		} `json:"mcp"`
	}
	for line := range strings.SplitSeq(setup, "\n") {
		if strings.HasPrefix(line, `{"mcp"`) {
			if err := json.Unmarshal([]byte(line), &config); err != nil || config.MCP.Servers["example"].URL != address {
				t.Fatalf("OpenCode config: %s: %v", line, err)
			}
		}
	}
	if !strings.Contains(setup, `'"'"'test'"'"'`) || !strings.Contains(setup, fmt.Sprintf("url = %q", address)) {
		t.Fatalf("unescaped setup: %s", setup)
	}
}

func TestListAuditAndVerifyAudit(t *testing.T) {
	ctx := t.Context()
	var out bytes.Buffer
	app := App{
		DBPath:   filepath.Join(t.TempDir(), "clavis.db"),
		ReadLine: func(context.Context, string, bool) ([]byte, error) { return []byte("correct horse"), nil },
		Out:      &out,
	}
	if err := app.Init(ctx, "passphrase"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(app.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	app.Store = st
	_, dbek, err := app.unlock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auditKey, err := crypto.SubKey(dbek, "audit")
	if err != nil {
		t.Fatal(err)
	}
	entry := store.AuditEntry{Secret: "github", Method: "GET", URL: "https://api.github.com/user", Decision: "allow-once"}
	if err := st.AppendAudit(ctx, auditKey, entry); err != nil {
		t.Fatal(err)
	}
	newest := store.AuditEntry{Secret: "github", Method: "GET", URL: "https://api.github.com/user", Decision: "deny"}
	if err := st.AppendAudit(ctx, auditKey, newest); err != nil {
		t.Fatal(err)
	}

	if err := app.ListAudit(ctx, 1); err != nil || !strings.Contains(out.String(), "deny") || strings.Contains(out.String(), "allow-once") {
		t.Fatalf("ListAudit printed %q, %v; want only the newest entry", out.String(), err)
	}
	out.Reset()
	if err := app.VerifyAudit(ctx); err != nil || out.String() != "2 entries, chain intact\n" {
		t.Fatalf("VerifyAudit printed %q, %v", out.String(), err)
	}
	out.Reset()
	// A key that did not write the chain stands in for a changed entry.
	if err := st.AppendAudit(ctx, []byte("another key"), store.AuditEntry{Secret: "forged"}); err != nil {
		t.Fatal(err)
	}
	if err := app.VerifyAudit(ctx); err == nil || !strings.Contains(out.String(), "forged") || strings.Contains(out.String(), "github") {
		t.Fatalf("VerifyAudit printed %q, %v; want only the failed entry", out.String(), err)
	}
}

// fakeFIDO2 puts fake libfido2 tools on PATH. The hmac secret is a function of the salt and a "key
// identity", so a second key gives a different secret for the same credential.
func fakeFIDO2(t *testing.T, key string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, script string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil { //nolint:gosec // test tool
			t.Fatal(err)
		}
	}
	write("fido2-token", "#!/bin/sh\ncase \"$1\" in -I) case \"$2\" in *nopin*) echo 'options: rk, up, noclientPin';; *) echo 'options: rk, up, clientPin';; esac; exit 0;; esac\necho '/dev/hidraw9: vendor=0x1050, product=0x0407 (test key)'\n")
	// Input comes from the -i file; a key with a PIN reads it from stdin, as the real tools do without a terminal.
	fromFile := "while [ $# -gt 1 ]; do case \"$1\" in -i) exec 3<\"$2\";; esac; shift; done\n"
	write("fido2-cred", "#!/bin/sh\neval \"device=\\${$#}\"\n"+fromFile+"read h <&3; read r <&3; read u <&3; read i <&3\n"+
		"case \"$device\" in *nopin*) ;; *) read pin; [ -n \"$pin\" ] || { echo 'PIN required' >&2; exit 1; } ;; esac\n"+
		"echo $h; echo $r; echo packed; echo YXV0aA==; echo Y3JlZC0x; echo cHVi; echo c2ln\n")
	write("fido2-assert", "#!/bin/sh\nall=\"$*\"\n"+fromFile+"read h <&3; read r <&3; read c <&3; read s <&3\n"+
		"case \"$all\" in *pin=true*) read pin; [ -n \"$pin\" ] || { echo 'PIN required' >&2; exit 1; } ;; esac\n"+
		"echo $h; echo $r; echo YXV0aA==; echo c2ln\n"+
		"printf '%s' \"$s$c"+key+"\" | sha256sum | cut -c1-64 | xxd -r -p | base64 -w0; echo\n")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestFIDO2BackendNeedsNoPassphrase(t *testing.T) {
	ctx := t.Context()
	fakeFIDO2(t, "key-A")
	q := &answers{queue: []string{"1", "", "1", "1234"}} // the one key, keep the name, PIN and touch, the PIN
	app := App{DBPath: filepath.Join(t.TempDir(), "clavis.db"), ReadLine: q.readLine, Out: &bytes.Buffer{}, Interactive: true}
	if err := app.Init(ctx, "fido2"); err != nil {
		t.Fatal(err)
	}
	// Unlocking asks the PIN and nothing else.
	var asked []string
	app.ReadLine = func(_ context.Context, label string, _ bool) ([]byte, error) {
		asked = append(asked, label)
		return []byte("1234"), nil
	}
	st, err := store.Open(app.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	app.Store = st
	_, dbek, err := app.unlock(ctx)
	slots, _ := st.Slots(ctx)
	if err != nil || len(dbek) != crypto.KeySize || len(slots) != 1 || slots[0].Backend != store.BackendFIDO2 || string(slots[0].Credential) != "cred-1" || !slots[0].PIN {
		t.Fatalf("unlock: %+v, %d-byte DBEK, %v", slots, len(dbek), err)
	}
	if len(asked) != 1 || asked[0] != "PIN for test key" {
		t.Fatalf("unlock asked %q", asked)
	}
	fakeFIDO2(t, "key-B")
	if _, _, err := app.unlock(ctx); err == nil {
		t.Fatal("another key unlocked the database")
	}
}

func TestInitRejectsAnUnknownBackend(t *testing.T) {
	app := App{DBPath: filepath.Join(t.TempDir(), "clavis.db")}
	if err := app.Init(t.Context(), "tpm"); err == nil || !strings.Contains(err.Error(), "unknown backend") {
		t.Fatalf("Init(tpm): %v", err)
	}
}

// answers scripts the terminal: each ReadLine returns the next answer, and records every label.
type answers struct {
	queue  []string
	labels []string
}

func (q *answers) readLine(_ context.Context, label string, _ bool) ([]byte, error) {
	q.labels = append(q.labels, label)
	if len(q.queue) == 0 {
		return nil, errors.New("asked more than scripted")
	}
	next := q.queue[0]
	q.queue = q.queue[1:]
	return []byte(next), nil
}

func TestMissingFlagsAreAskedForOnATerminal(t *testing.T) {
	ctx := t.Context()
	fakeFIDO2(t, "key-A")
	// init with no backend picks fido2 from the menu; two keys listed, the second is chosen.
	q := &answers{queue: []string{"2", "2", ""}}
	app := App{DBPath: filepath.Join(t.TempDir(), "clavis.db"), ReadLine: q.readLine, Out: &bytes.Buffer{}, Interactive: true}
	twoKeys(t)
	if err := app.Init(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if len(q.labels) != 3 || !strings.Contains(q.labels[0], "1) a passphrase") || !strings.Contains(q.labels[1], "2) Nitrokey 3  vendor=0x20a0, product=0x42b2  /dev/nopin10") ||
		!strings.Contains(q.labels[2], "Name for this key") {
		t.Fatalf("menus shown: %q", q.labels)
	}
	st, err := store.Open(app.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	app.Store = st
	slots, err := st.Slots(ctx)
	if err != nil || len(slots) != 1 || slots[0].Backend != store.BackendFIDO2 || slots[0].Label != "Nitrokey 3" || slots[0].PIN {
		t.Fatalf("slots = %+v, %v", slots, err)
	}

	// import with nothing on the command line asks for name and hosts.
	q.queue = []string{"github", "api.github.com, uploads.github.com"}
	app.ReadSecret = func() ([]byte, error) { return []byte("token"), nil }
	if err := app.Import(ctx, "", ""); err != nil {
		t.Fatal(err)
	}
	secrets, err := st.ListSecrets(ctx)
	if err != nil || len(secrets) != 1 || secrets[0].Name != "github" || len(secrets[0].Hosts) != 2 {
		t.Fatalf("imported %+v, %v", secrets, err)
	}

	// Without a terminal a missing flag is an error, not a hang.
	app.Interactive = false
	if err := app.Import(ctx, "", "api.github.com"); err == nil || !strings.Contains(err.Error(), "missing --name") {
		t.Fatalf("non-interactive import: %v", err)
	}
	fresh := App{DBPath: filepath.Join(t.TempDir(), "clavis.db"), ReadLine: q.readLine, Out: &bytes.Buffer{}}
	if err := fresh.Init(ctx, ""); err == nil || !strings.Contains(err.Error(), "no terminal") {
		t.Fatalf("non-interactive init: %v", err)
	}
}

// twoKeys makes the fake fido2-token list a second key, so the menu has something to choose.
func twoKeys(t *testing.T) {
	t.Helper()
	dir, _, _ := strings.Cut(os.Getenv("PATH"), string(os.PathListSeparator))
	script := "#!/bin/sh\ncase \"$1\" in -I) case \"$2\" in *nopin*) echo 'options: rk, up, noclientPin';; *) echo 'options: rk, up, clientPin';; esac; exit 0;; esac\necho '/dev/hidraw9: vendor=0x1050, product=0x0407 (test key)'\necho '/dev/nopin10: vendor=0x20a0, product=0x42b2 (Nitrokey 3)'\n"
	if err := os.WriteFile(filepath.Join(dir, "fido2-token"), []byte(script), 0o700); err != nil { //nolint:gosec // test tool
		t.Fatal(err)
	}
}

func TestSlotsEnrollUnlockAndRevoke(t *testing.T) {
	ctx := t.Context()
	passphrase := "correct horse"
	var out bytes.Buffer
	app := App{
		DBPath:   filepath.Join(t.TempDir(), "clavis.db"),
		ReadLine: func(context.Context, string, bool) ([]byte, error) { return []byte(passphrase), nil },
		Out:      &out,
	}
	if err := app.Init(ctx, "passphrase"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(app.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	app.Store = st

	// A key is enrolled with the passphrase as proof; from then on the key opens the database alone.
	fakeFIDO2(t, "key-A")
	q0 := &answers{queue: []string{passphrase, "1", "", "1", "1234"}} // passphrase as proof, the one key, keep the name, PIN and touch, the PIN
	app.ReadLine, app.Interactive = q0.readLine, true
	if err := app.Enroll(ctx, "fido2", false); err != nil {
		t.Fatal(err)
	}
	app.Interactive = false
	pinOnly := func(_ context.Context, label string, _ bool) ([]byte, error) {
		if !strings.HasPrefix(label, "PIN for") {
			t.Fatalf("asked %q with a key plugged in", label)
		}
		return []byte("1234"), nil
	}
	app.ReadLine = pinOnly
	if _, _, err := app.unlock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := app.Enroll(ctx, "passphrase", false); err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Fatalf("second passphrase slot: %v", err)
	}

	// Revoking the passphrase slot needs the key; revoking the last slot is refused.
	if err := app.Revoke(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err := app.Revoke(ctx, 2); err == nil || !strings.Contains(err.Error(), "last slot") {
		t.Fatalf("revoke last: %v", err)
	}
	if err := app.Revoke(ctx, 7); err == nil || !strings.Contains(err.Error(), "no slot 7") {
		t.Fatalf("revoke missing: %v", err)
	}

	// Without a name or an id, delete and revoke offer what is there.
	app.ReadSecret = func() ([]byte, error) { return []byte("token"), nil }
	if err := app.Import(ctx, "github", "api.github.com"); err != nil {
		t.Fatal(err)
	}
	q := &answers{queue: []string{"1"}}
	app.ReadLine, app.Interactive = q.readLine, true
	if err := app.Delete(ctx, ""); err != nil || !strings.Contains(q.labels[0], "1) github  api.github.com") {
		t.Fatalf("delete menu: %q, %v", q.labels, err)
	}
	if secrets, _ := st.ListSecrets(ctx); len(secrets) != 0 {
		t.Fatalf("delete left %+v", secrets)
	}
	q.queue = []string{"1"}
	if err := app.Revoke(ctx, 0); err == nil || !strings.Contains(q.labels[1], "1) 2  fido2") {
		t.Fatalf("revoke menu: %q, %v", q.labels, err)
	}
	app.Interactive = false

	// A generated recovery passphrase is printed once and opens the database when the key is gone.
	out.Reset()
	app.ReadLine = pinOnly
	if err := app.Enroll(ctx, "passphrase", true); err != nil {
		t.Fatal(err)
	}
	recovery := regexp.MustCompile(`\n  ([A-Z2-7]{26})\n`).FindStringSubmatch(out.String())
	if recovery == nil {
		t.Fatalf("no recovery passphrase printed:\n%s", out.String())
	}
	t.Setenv("PATH", t.TempDir()) // no fido2 tools: the key slot fails and the passphrase is asked
	app.ReadLine = func(context.Context, string, bool) ([]byte, error) { return []byte(recovery[1]), nil }
	if _, dbek, err := app.unlock(ctx); err != nil || len(dbek) != crypto.KeySize {
		t.Fatalf("unlock with the recovery passphrase: %v", err)
	}
	out.Reset()
	if err := app.Slots(ctx); err != nil || !strings.Contains(out.String(), "fido2") || !strings.Contains(out.String(), "passphrase") {
		t.Fatalf("Slots printed %q, %v", out.String(), err)
	}
}

type mcpTransport func(*http.Request) (*http.Response, error)

func (f mcpTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func waitForLoginCancellation(ctx context.Context, _ string, _ bool) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// captureLoginURL reads the latest authorization URL printed to the terminal.
// These tests do not run in parallel.
func captureLoginURL(t *testing.T) func() string {
	t.Helper()
	output, err := os.CreateTemp(t.TempDir(), "login-output")
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = output
	t.Cleanup(func() {
		os.Stderr = previous
		if err := output.Close(); err != nil {
			t.Error(err)
		}
	})
	return func() string {
		t.Helper()
		data, err := os.ReadFile(output.Name())
		if err != nil {
			t.Fatal(err)
		}
		links := regexp.MustCompile(`https://\S+`).FindAllString(string(data), -1)
		if len(links) == 0 {
			t.Fatal("login did not print an authorization URL")
		}
		return links[len(links)-1]
	}
}

func unusedCallbackURL(t *testing.T) string {
	t.Helper()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("http://localhost:%d", port)
}

func assertCallbackClosed(t *testing.T, address string) {
	t.Helper()
	callback, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	dialer := net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(t.Context(), "tcp", callback.Host)
	if err == nil {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
		t.Fatal("the callback listener is still open")
	}
}

func visitCallback(t *testing.T, method, address, host string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page, readErr := io.ReadAll(resp.Body)
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("callback responses must not be cached or leak their URL as a referrer")
	}
	return resp.StatusCode, string(page)
}
