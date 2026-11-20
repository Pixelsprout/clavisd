package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"clavisd/internal/prompt"
)

const (
	form     = "application/x-www-form-urlencoded"      // content type of a form token request
	loginReq = "grant_type=authorization_code&code=abc" // token request of a new login
)

// fakeProvider is an OAuth server. It records the last request on any path.
type fakeProvider struct {
	mu            sync.Mutex // guards the fields below
	tokenResponse string     // what POST /oauth/token returns next
	lastBody      string     // body of the last request
	lastBearer    string     // Authorization header of the last request
}

// ServeHTTP answers token requests with tokenResponse, and everything else with an empty 200.
func (p *fakeProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	p.lastBody, p.lastBearer = string(body), r.Header.Get("Authorization")
	if r.URL.Path != "/oauth/token" {
		return
	}
	if _, err := io.WriteString(w, p.tokenResponse); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// respondWith sets what the token URL returns next.
func (p *fakeProvider) respondWith(tokenResponse string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokenResponse = tokenResponse
}

// last returns the body and the Authorization header of the last request.
func (p *fakeProvider) last() (body, bearer string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastBody, p.lastBearer
}

// oauthFixture is a fixture whose bound server is an OAuth provider.
type oauthFixture struct {
	*fixture                // the proxy, its client and the bound server
	provider  *fakeProvider // handler of the bound server
	login     string        // the name Clavis gives a login at the provider
	questions []string      // every dialog the proxy showed
}

// newOAuthFixture starts a proxy and a provider. The dialog always gives answer.
func newOAuthFixture(t *testing.T, answer prompt.Decision) *oauthFixture {
	t.Helper()
	f := &oauthFixture{fixture: newFixture(t, answer), provider: &fakeProvider{}}
	f.bound.Config.Handler = f.provider
	f.login = "oauth-" + strings.NewReplacer(".", "-", ":", "-").Replace(f.bound.Listener.Addr().String())
	f.proxy.Ask = func(_ context.Context, r prompt.Request) (prompt.Decision, error) {
		f.questions = append(f.questions, r.Question)
		return answer, nil
	}
	return f
}

// post sends body to the provider through the proxy. It returns the status and the JSON fields that the tool sees.
func (f *oauthFixture) post(t *testing.T, path, contentType, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.bound.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	seen, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(seen), "real") {
		t.Fatalf("a real token reached the tool: %s", seen)
	}
	var fields map[string]any
	if resp.StatusCode == http.StatusOK && len(seen) > 0 {
		if err := json.Unmarshal(seen, &fields); err != nil {
			t.Fatalf("response %q: %v", seen, err)
		}
	}
	return resp.StatusCode, fields
}

// useToken sends placeholder as a bearer token to target, which must accept the request.
func (f *oauthFixture) useToken(t *testing.T, placeholder any, target string) {
	t.Helper()
	f.stub = placeholder.(string)
	if status := f.get(t, target, false); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
}

func TestOAuthLoginThenRefresh(t *testing.T) {
	f := newOAuthFixture(t, prompt.AllowOnce)

	// Login: the tool trades a code for tokens.
	f.provider.respondWith(`{"access_token":"real-access-1","refresh_token":"real+refresh/1=","expires_in":3600}`)
	status, login := f.post(t, "/oauth/token", form, loginReq)
	if status != http.StatusOK || login["expires_in"] != float64(3600) {
		t.Fatalf("login: status = %d, fields = %v", status, login)
	}
	f.useToken(t, login["access_token"], f.bound.URL+"/api")
	if _, bearer := f.provider.last(); bearer != "Bearer real-access-1" {
		t.Fatalf("API received %q", bearer)
	}

	// Refresh: the tool sends the refresh placeholder, the provider must get the real token.
	f.provider.respondWith(`{"access_token":"real-access-2","refresh_token":"real-refresh-2"}`)
	status, refreshed := f.post(t, "/oauth/token", form, "grant_type=refresh_token&refresh_token="+login["refresh_token"].(string))
	if status != http.StatusOK {
		t.Fatalf("refresh: status = %d", status)
	}
	if body, _ := f.provider.last(); body != "grant_type=refresh_token&refresh_token=real%2Brefresh%2F1%3D" {
		t.Fatalf("provider received refresh request %q", body)
	}
	if refreshed["access_token"] != login["access_token"] || refreshed["refresh_token"] != login["refresh_token"] {
		t.Fatalf("placeholders changed on refresh: %v, then %v", login, refreshed)
	}
	f.useToken(t, refreshed["access_token"], f.bound.URL+"/api")
	if _, bearer := f.provider.last(); bearer != "Bearer real-access-2" {
		t.Fatalf("API received %q after refresh", bearer)
	}

	// Only the login asks to store tokens. After that, each token asks like any other secret.
	want := []string{
		`Store a new login as "` + f.login + `"?`,
		`Use secret "` + f.login + `-access"?`,
		`Use secret "` + f.login + `-refresh"?`,
		`Use secret "` + f.login + `-access"?`,
	}
	if strings.Join(f.questions, "|") != strings.Join(want, "|") {
		t.Fatalf("dialogs = %q, want %q", f.questions, want)
	}
}

func TestRefreshTokenGoesOnlyToItsTokenURL(t *testing.T) {
	f := newOAuthFixture(t, prompt.AllowOnce)
	f.provider.respondWith(`{"access_token":"real-access","refresh_token":"real-refresh"}`)
	_, login := f.post(t, "/oauth/token", form, loginReq)
	placeholder := login["refresh_token"].(string)

	// Another URL of the token host could store the body and show it later.
	refreshReq := "grant_type=refresh_token&refresh_token=" + placeholder
	f.post(t, "/other", form, refreshReq)
	if body, _ := f.provider.last(); body != refreshReq {
		t.Fatalf("another URL received body %q", body)
	}
	f.useToken(t, placeholder, f.bound.URL+"/oauth/token")
	if _, bearer := f.provider.last(); bearer != "Bearer "+placeholder {
		t.Fatalf("the token URL received header %q", bearer)
	}
}

func TestDeniedLoginStoresNothing(t *testing.T) {
	f := newOAuthFixture(t, prompt.Deny)
	f.provider.respondWith(`{"access_token":"real-access","refresh_token":"real-refresh"}`)
	if status, _ := f.post(t, "/oauth/token", form, loginReq); status != http.StatusForbidden {
		t.Fatalf("status = %d", status)
	}
	secrets, err := f.proxy.Store.ListSecrets(t.Context())
	if err != nil || len(secrets) != 1 { // the fixture's own secret
		t.Fatalf("stored secrets = %v, %v", secrets, err)
	}
}

func TestJWTPlaceholderKeepsHeaderAndPayload(t *testing.T) {
	f := newOAuthFixture(t, prompt.AllowOnce)
	const jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJyZWFsIn0.c2lnbmF0dXJl"
	const readable = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJyZWFsIn0."

	// A JSON login, with a refresh token that needs escaping inside JSON.
	f.provider.respondWith(`{"id_token":"` + jwt + `","access_token":"` + jwt + `","refresh_token":"real-\"quoted\"-refresh"}`)
	_, login := f.post(t, "/oauth/token", "application/json", `{"grant_type":"authorization_code","code":"abc"}`)
	access := login["access_token"].(string)
	if !strings.HasPrefix(access, readable+"clavis_stub_"+f.login+"-access_") {
		t.Fatalf("access placeholder = %q", access)
	}
	f.useToken(t, access, f.bound.URL+"/api")
	if _, bearer := f.provider.last(); bearer != "Bearer "+jwt {
		t.Fatalf("API received %q", bearer)
	}

	f.post(t, "/oauth/token", "application/json", `{"grant_type":"refresh_token","refresh_token":"`+login["refresh_token"].(string)+`"}`)
	if body, _ := f.provider.last(); body != `{"grant_type":"refresh_token","refresh_token":"real-\"quoted\"-refresh"}` {
		t.Fatalf("provider received refresh request %q", body)
	}
}

func TestTokenResponseThatIsNotJSONIsBlocked(t *testing.T) {
	f := newOAuthFixture(t, prompt.AllowOnce)
	f.provider.respondWith("access_token=real-access&token_type=bearer")
	if status, _ := f.post(t, "/oauth/token", form, loginReq); status != http.StatusBadGateway {
		t.Fatalf("status = %d", status)
	}
}

func TestOnlyATokenRequestIsRewritten(t *testing.T) {
	f := newOAuthFixture(t, prompt.AllowOnce)
	// A chat about OAuth is not a token request: grant_type is not a field of the body.
	f.provider.respondWith(`{"access_token":"example"}`)
	_, answer := f.post(t, "/oauth/token", "application/json", `{"messages":[{"content":"what is \"grant_type\"?"}]}`)
	if answer["access_token"] != "example" || len(f.questions) != 0 {
		t.Fatalf("response = %v after dialogs %q", answer, f.questions)
	}
}
