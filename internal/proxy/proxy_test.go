package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/reznik99/clavisd/internal/crypto"
	"github.com/reznik99/clavisd/internal/prompt"
	"github.com/reznik99/clavisd/internal/store"
	"github.com/reznik99/clavisd/internal/vault"
)

// realToken is the value of the secret in every fixture.
const realToken = "real-token"

// upstream is a TLS server that records the credentials it receives.
type upstream struct {
	*httptest.Server            // the server itself
	mu               sync.Mutex // guards seen
	seen             []string   // one credential per request received
}

// newUpstream starts a server that the test closes at its end.
func newUpstream(t testing.TB) *upstream {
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

// received returns the credentials of all requests so far.
func (u *upstream) received() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.seen
}

// fixture is a running proxy with one secret, and a client that goes through it.
type fixture struct {
	proxy  *Proxy         // the proxy under test
	dbPath string         // database file of the proxy
	client *http.Client   // sends requests through the proxy and trusts its CA
	roots  *x509.CertPool // the proxy's CA, which the client trusts
	bound  *upstream      // the secret is bound to this server only
	stub   string         // the stub that get sends
	asked  int            // number of dialogs shown
}

// newFixture starts a proxy whose dialog always gives answer.
func newFixture(t testing.TB, answer prompt.Decision) *fixture {
	t.Helper()
	ctx := t.Context()
	f := &fixture{bound: newUpstream(t)}

	certPEM, keyPEM, err := crypto.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, crypto.KeySize)
	sealed, err := crypto.Seal(key, keyPEM, []byte(crypto.CAKeyAAD))
	if err != nil {
		t.Fatal(err)
	}
	f.dbPath = filepath.Join(t.TempDir(), "clavis.db")
	if err := store.Create(ctx, f.dbPath, store.Meta{CACert: certPEM, CAKey: sealed}, store.Slot{
		Backend: store.BackendPassphrase, Label: "passphrase", Salt: []byte("salt"), WrappedDBEK: []byte("dbek"),
	}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(key, certPEM, sealed)
	if err != nil {
		t.Fatal(err)
	}
	st.SetVault(v)
	boundHost := f.bound.Listener.Addr().String()
	if f.stub, err = st.AddSecret(ctx, store.KindStatic, "github", []string{boundHost}, []byte(realToken)); err != nil {
		t.Fatal(err)
	}

	f.proxy = &Proxy{
		Store: st,
		Approve: func(context.Context, prompt.Request) (prompt.Decision, error) {
			f.asked++
			return answer, nil
		},
		// httptest servers share one certificate, so this trusts every upstream.
		Transport: f.bound.Client().Transport.(*http.Transport),
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	f.roots = x509.NewCertPool()
	f.roots.AppendCertsFromPEM(certPEM)
	f.serve(t)
	return f
}

// serve starts a proxy server from f.proxy as it is now, and points the client at it.
func (f *fixture) serve(t testing.TB) {
	t.Helper()
	server := httptest.NewServer(f.proxy.Handler())
	t.Cleanup(server.Close)
	proxyURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	f.client = &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: f.roots},
	}}
}

// get sends the stub as a bearer token and returns the status, or 0 if the request failed.
func (f *fixture) get(t *testing.T, target string, basic bool) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	if err != nil {
		t.Error(err)
		return 0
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
		t.Error(err)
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
	count, failed, err := f.proxy.Store.VerifyAudit(t.Context())
	if err != nil || count != 1 || len(failed) != 0 {
		t.Fatalf("VerifyAudit = %d, %v, %v", count, failed, err)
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

func TestOpenDialogDoesNotBlockGrantedSecret(t *testing.T) {
	f := newFixture(t, prompt.AllowSession)
	f.get(t, f.bound.URL, false) // grants the first secret until restart

	host := f.bound.Listener.Addr().String()
	stub, err := f.proxy.Store.AddSecret(t.Context(), store.KindStatic, "other", []string{host}, []byte("other-token"))
	if err != nil {
		t.Fatal(err)
	}
	other := *f
	other.stub = stub

	// The dialog for the second secret stays open until the test answers it.
	opened := make(chan struct{})
	answer := make(chan struct{})
	f.proxy.Approve = func(context.Context, prompt.Request) (prompt.Decision, error) {
		close(opened)
		<-answer
		return prompt.Deny, nil
	}
	denied := make(chan int, 1)
	go func() { denied <- other.get(t, f.bound.URL, false) }()
	<-opened

	granted := make(chan int, 1)
	go func() { granted <- f.get(t, f.bound.URL, false) }()
	select {
	case status := <-granted:
		if status != http.StatusOK {
			t.Errorf("granted request: status = %d", status)
		}
	case <-time.After(3 * time.Second):
		t.Error("a granted request waited for another secret's dialog")
	}
	close(answer)
	if status := <-denied; status != http.StatusForbidden {
		t.Errorf("denied request: status = %d", status)
	}
}

func TestFilledSecretIsNeverShownOrStored(t *testing.T) {
	f := newFixture(t, prompt.AllowOnce)
	host := f.bound.Listener.Addr().String()
	other, err := f.proxy.Store.AddSecret(t.Context(), store.KindStatic, "other", []string{host}, []byte("other-token"))
	if err != nil {
		t.Fatal(err)
	}
	var shown []prompt.Request
	f.proxy.Approve = func(_ context.Context, r prompt.Request) (prompt.Decision, error) {
		shown = append(shown, r)
		return prompt.AllowOnce, nil
	}

	// The first stub is in the query, so it is already filled when the proxy asks about the second.
	inQuery := f.stub
	f.stub = other
	if status := f.get(t, f.bound.URL+"/?key="+inQuery, false); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if got := f.bound.received(); len(got) != 1 || got[0] != "Bearer other-token" {
		t.Fatalf("upstream received %q", got)
	}
	// Both dialogs show the query as the client sent it, with the stub.
	if dialogs := fmt.Sprint(shown); len(shown) != 2 || strings.Contains(dialogs, realToken) || shown[1].Path != "/?key="+inQuery {
		t.Fatalf("dialogs showed %s", dialogs)
	}
	database, err := os.ReadFile(f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(database, []byte(realToken)) {
		t.Fatal("the database file holds a secret in plaintext")
	}
}

func TestUpstreamCertificateIsVerified(t *testing.T) {
	f := newFixture(t, prompt.AllowOnce)
	f.proxy.Transport = nil // the host's root CAs do not trust the test server
	f.serve(t)
	f.get(t, f.bound.URL, false)
	if got := f.bound.received(); len(got) != 0 {
		t.Fatalf("secret sent to an unverified server: %q", got)
	}
}

func TestAClientThatGivesUpCancelsItsDialog(t *testing.T) {
	f := newFixture(t, prompt.AllowOnce)
	dialogEnded := make(chan error, 1)
	f.proxy.Approve = func(ctx context.Context, _ prompt.Request) (prompt.Decision, error) {
		<-ctx.Done() // the client hangs up first
		dialogEnded <- ctx.Err()
		return prompt.Deny, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	// A POST: the server watches the connection only once the body is read, which bufferBody does.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.bound.URL, strings.NewReader(`{"model":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.stub)
	if _, err := f.client.Do(req); err == nil { //nolint:bodyclose // never answered
		t.Fatal("answered without a decision")
	}
	select {
	case err := <-dialogEnded:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("dialog ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dialog outlived the client")
	}
	if got := f.bound.received(); len(got) != 0 {
		t.Fatalf("forwarded for a client that left: %q", got)
	}
}

func TestBufferBodyMakesKnownLengthBodiesReplayable(t *testing.T) {
	p := &Proxy{}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.github.com/", strings.NewReader("0123456789"))
	release, err := p.bufferBody(req)
	if err != nil {
		t.Fatal(err)
	}
	again, err := req.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	first, _ := io.ReadAll(req.Body)
	second, _ := io.ReadAll(again)
	if string(first) != "0123456789" || string(second) != "0123456789" || p.buffered.Load() != 10 {
		t.Fatalf("body %q, replay %q, %d bytes held", first, second, p.buffered.Load())
	}
	release()
	if p.buffered.Load() != 0 {
		t.Fatalf("%d bytes held after release", p.buffered.Load())
	}
	// Chunked bodies, oversize bodies, and bodies past the budget stream as they are.
	p.buffered.Store(maxBufferedTotal - 5)
	for _, length := range []int64{-1, maxBufferedBody + 1, 10} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.github.com/", strings.NewReader("0123456789"))
		req.ContentLength = length
		if _, err := p.bufferBody(req); err != nil || req.GetBody != nil || p.buffered.Load() != maxBufferedTotal-5 {
			t.Fatalf("length %d: replayable %v, %d bytes held, %v", length, req.GetBody != nil, p.buffered.Load(), err)
		}
	}
}
