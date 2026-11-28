package oauth

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// testJWT returns a JWT with the given claims and signature.
func testJWT(claims, signature string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"RS256"}`)) + "." + encode([]byte(claims)) + "." + signature
}

func TestFormExchangeReadsExpiryFromTheToken(t *testing.T) {
	// The provider wants a form, and its answer has no expires_in.
	var form string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		form = r.Header.Get("Content-Type") + " " + r.PostForm.Get("grant_type") + " " + r.PostForm.Get("code_verifier")
		if _, err := w.Write([]byte(`{"access_token":"` + testJWT(`{"exp":4102444800}`, "sig") + `","refresh_token":"refresh"}`)); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)

	provider := Provider{TokenURL: server.URL, IsFormExchange: true}
	login, err := provider.ExchangeCode(t.Context(), server.Client(), "code", "state", "verifier")
	if err != nil {
		t.Fatal(err)
	}
	if form != "application/x-www-form-urlencoded authorization_code verifier" {
		t.Fatalf("provider received %q", form)
	}
	if login.ExpiresAt.Unix() != 4102444800 || login.RefreshToken != "refresh" {
		t.Fatalf("login = %+v", login)
	}
}

func TestCodexLoginFileHoldsNoWorkingToken(t *testing.T) {
	login := Login{
		AccessToken:  testJWT(`{"sub":"user"}`, "access-signature"),
		RefreshToken: "real-refresh",
		IDToken:      testJWT(`{"https://api.openai.com/auth":{"chatgpt_account_id":"account-1"}}`, "id-signature"),
	}
	file, err := OpenAI.Setup(t.Context(), nil, "clavis_stub_openai_0123456789abcdef", login)
	if err != nil {
		t.Fatal(err)
	}
	accessClaims := login.AccessToken[:strings.LastIndex(login.AccessToken, ".")+1]
	for _, want := range []string{`"account_id": "account-1"`, accessClaims + "clavis_stub_openai_0123456789abcdef", `"auth_mode": "chatgpt"`} {
		if !strings.Contains(file, want) {
			t.Errorf("login file lacks %q:\n%s", want, file)
		}
	}
	for _, secret := range []string{"access-signature", "id-signature", "real-refresh"} {
		if strings.Contains(file, secret) {
			t.Errorf("login file holds %q:\n%s", secret, file)
		}
	}
}

func TestClaudeCredentialsFileHoldsNoWorkingToken(t *testing.T) {
	login := Login{AccessToken: "sk-ant-oat01-real-access", RefreshToken: "sk-ant-ort01-real-refresh"}
	// The profile endpoint, which must see the real token.
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != anthropicProfileURL || r.Header.Get("Authorization") != "Bearer sk-ant-oat01-real-access" {
			t.Errorf("profile request: %s %s %q", r.Method, r.URL, r.Header.Get("Authorization"))
		}
		body := `{"organization":{"organization_type":"claude_max","rate_limit_tier":"default_claude_max_5x"}}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	file, err := Anthropic.Setup(t.Context(), client, "clavis_stub_anthropic_0123456789abcdef", login)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"accessToken": "clavis_stub_anthropic_0123456789abcdef"`,
		`"refreshToken": "clavis_stub_anthropic_0123456789abcdef"`,
		`"user:inference"`,
		`"subscriptionType": "max"`,
		`"rateLimitTier": "default_claude_max_5x"`,
		"chmod 600 ~/.claude/.credentials.json",
	} {
		if !strings.Contains(file, want) {
			t.Errorf("login file lacks %q:\n%s", want, file)
		}
	}
	for _, secret := range []string{"real-access", "real-refresh"} {
		if strings.Contains(file, secret) {
			t.Errorf("login file holds %q:\n%s", secret, file)
		}
	}
}

func TestClaudeCredentialsFileWithoutAPlan(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("profile endpoint down")
	})}
	file, err := Anthropic.Setup(t.Context(), client, "clavis_stub_anthropic_0123456789abcdef", Login{AccessToken: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(file, `"accessToken"`) || strings.Contains(file, "subscriptionType") {
		t.Errorf("login file without a plan:\n%s", file)
	}
}

// roundTripFunc stands in for the network.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOnlyAJWTKeepsReadableParts(t *testing.T) {
	const stub = "clavis_stub_acme_0123456789abcdef"
	jwt := testJWT(`{"sub":"user"}`, "signature")
	stubbed := Login{AccessToken: "opaque.with.dots", IDToken: jwt}.StubTokens(stub)
	if stubbed.AccessToken != stub {
		t.Errorf("an opaque token became %q, want the stub alone", stubbed.AccessToken)
	}
	if want := jwt[:strings.LastIndex(jwt, ".")] + ".removed"; stubbed.IDToken != want {
		t.Errorf("a JWT became %q, want %q", stubbed.IDToken, want)
	}
}
