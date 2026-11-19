package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"

	"clavisd/internal/crypto"
	"clavisd/internal/prompt"
	"clavisd/internal/store"
)

const realToken = "real-token"

// upstream is a TLS server that records the credentials it receives.
type upstream struct {
	*httptest.Server
	mu   sync.Mutex
	seen []string
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	u.Server = httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		defer u.mu.Unlock()
		if _, password, ok := r.BasicAuth(); ok {
			u.seen = append(u.seen, password)
			return
		}
		u.seen = append(u.seen, r.Header.Get("Authorization"))
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *upstream) received() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.seen
}

type fixture struct {
	proxy  *Proxy
	client *http.Client
	bound  *upstream // the secret is bound to this server only
	stub   string
	asked  int
}

func newFixture(t *testing.T, answer prompt.Decision) *fixture {
	t.Helper()
	ctx := t.Context()
	f := &fixture{bound: newUpstream(t)}

	certPEM, keyPEM, err := crypto.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "clavis.db")
	if err := store.Create(ctx, path, store.Meta{
		Backend: store.BackendPassphrase, KDFSalt: []byte("salt"), WrappedDBEK: []byte("dbek"), CACert: certPEM, CAKey: keyPEM,
	}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, crypto.KeySize)
	boundHost := f.bound.Listener.Addr().String()
	if f.stub, err = st.AddSecret(ctx, key, "github", []string{boundHost}, []byte(realToken)); err != nil {
		t.Fatal(err)
	}

	f.proxy = &Proxy{
		Store: st, DBEK: key, AuditKey: key, CA: ca,
		Ask: func(context.Context, prompt.Request) (prompt.Decision, error) {
			f.asked++
			return answer, nil
		},
		// httptest servers share one certificate, so this trusts every upstream.
		Transport: f.bound.Client().Transport.(*http.Transport),
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.proxy.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		server.Close()
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	proxyURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	f.client = &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
	return f
}

// get sends the stub as a bearer token and returns the status, or 0 if the request failed.
func (f *fixture) get(t *testing.T, target string, basic bool) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.stub)
	if basic {
		req.SetBasicAuth("x-access-token", f.stub)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return 0
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

func TestAllowOnceSendsTheRealSecretAndAudits(t *testing.T) {
	f := newFixture(t, prompt.AllowOnce)
	if status := f.get(t, f.bound.URL, false); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if got := f.bound.received(); len(got) != 1 || got[0] != "Bearer "+realToken {
		t.Fatalf("upstream received %q", got)
	}
	if count, err := f.proxy.Store.VerifyAudit(t.Context(), f.proxy.AuditKey); err != nil || count != 1 {
		t.Fatalf("VerifyAudit = %d, %v", count, err)
	}
}

func TestBasicCredentialsAreRewritten(t *testing.T) {
	f := newFixture(t, prompt.AllowOnce)
	f.get(t, f.bound.URL, true)
	if got := f.bound.received(); len(got) != 1 || got[0] != realToken {
		t.Fatalf("upstream received %q", got)
	}
}

func TestDenyBlocksTheRequest(t *testing.T) {
	f := newFixture(t, prompt.Deny)
	if status := f.get(t, f.bound.URL, false); status != http.StatusForbidden {
		t.Fatalf("status = %d", status)
	}
	if got := f.bound.received(); len(got) != 0 {
		t.Fatalf("upstream received %q", got)
	}
}

func TestStubForAnotherHostIsForwardedUnfilled(t *testing.T) {
	f := newFixture(t, prompt.AllowOnce)
	other := newUpstream(t)
	if status := f.get(t, other.URL, false); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if got := other.received(); len(got) != 1 || got[0] != "Bearer "+f.stub || f.asked != 0 {
		t.Fatalf("upstream received %q after %d prompts", got, f.asked)
	}
}

func TestSessionGrantAsksOnce(t *testing.T) {
	f := newFixture(t, prompt.AllowSession)
	f.get(t, f.bound.URL, false)
	f.get(t, f.bound.URL, false)
	if got := f.bound.received(); len(got) != 2 || f.asked != 1 {
		t.Fatalf("upstream received %q after %d prompts", got, f.asked)
	}
}

func TestUpstreamCertificateIsVerified(t *testing.T) {
	f := newFixture(t, prompt.AllowOnce)
	f.proxy.Transport = nil // the host's root CAs do not trust the test server
	f.get(t, f.bound.URL, false)
	if got := f.bound.received(); len(got) != 0 {
		t.Fatalf("secret sent to an unverified server: %q", got)
	}
}
