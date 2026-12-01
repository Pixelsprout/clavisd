// Package proxy intercepts HTTPS from its clients and swaps secret stubs for real secrets.
package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/reznik99/clavisd/internal/oauth"
	"github.com/reznik99/clavisd/internal/prompt"
	"github.com/reznik99/clavisd/internal/store"
)

var (
	// errDenied means that the user refused, or that the dialog failed.
	errDenied = errors.New("denied")

	// errTimeout means that nobody answered the dialog in time.
	errTimeout = errors.New("approval timed out")
)

const (
	// maxBufferedBody is the largest request body kept in memory, the Anthropic API's own limit. Larger
	// bodies and bodies of unknown length stream.
	maxBufferedBody = 32 << 20

	// maxBufferedTotal bounds the bodies in memory at once. Past it a body streams, so a flood of large
	// requests from the sandbox cannot exhaust the daemon.
	maxBufferedTotal = 128 << 20
)

// Proxy is the state of the daemon. Set the exported fields, then call Handler once.
type Proxy struct {
	Store     *store.Store              // secrets and the audit log
	LockAfter time.Duration             // time from each successful unlock
	Transport *http.Transport           // sends requests upstream; nil means direct connections with the system roots
	Providers map[string]oauth.Provider // where to refresh each login, by secret name
	grants    sync.Map                  // secrets approved until restart, by name
	buffered  atomic.Int64              // bytes of request bodies in memory, within maxBufferedTotal
	dialogMu  sync.Mutex                // one dialog at a time
	refreshMu sync.Mutex                // one token refresh at a time
	unlockMu  sync.Mutex                // one unlock at a time

	Unlock  func(context.Context) error                                    // Unlock opens the store's vault on the first connection.
	Approve func(context.Context, prompt.Request) (prompt.Decision, error) // Shows the approval dialog
}

// Handler returns the HTTP proxy that clients connect to.
func (p *Proxy) Handler() http.Handler {
	if p.Transport == nil {
		p.Transport = http.DefaultTransport.(*http.Transport).Clone()
		p.Transport.Proxy = nil
	}
	errorLog := slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)

	// forward sends a request to its host and copies the answer back.
	forward := &httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.Out.URL.RawQuery = r.In.URL.RawQuery },
		Transport: p.Transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if !errors.Is(err, context.Canceled) {
				slog.Warn("Upstream request failed", "method", r.Method, "host", r.URL.Host, "error", err)
			}
			http.Error(w, "clavis: "+http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		},
	}

	// inner serves the requests inside the TLS tunnels. connect feeds it the decrypted connections.
	decrypted := &connListener{conns: make(chan net.Conn)}
	inner := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.URL.Scheme, r.URL.Host = "https", r.Host
			p.serve(w, r, forward)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute, // a 32 MiB body on a slow link
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          errorLog,
	}
	go func() { _ = inner.Serve(decrypted) }()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			p.connect(w, r, decrypted)
			return
		}
		p.serve(w, r, forward)
	})
}

// connect answers a CONNECT, starts TLS on the connection with a certificate for the host, and hands it
// to the inner server.
func (p *Proxy) connect(w http.ResponseWriter, r *http.Request, decrypted *connListener) {
	if err := p.unlocked(r.Context()); err != nil {
		slog.Warn("Connection refused, database locked", "host", r.Host, "error", err)
		http.Error(w, "clavis: locked", http.StatusServiceUnavailable)
		return
	}
	config, err := p.tlsConfig(r.Host)
	if err != nil {
		slog.Error("Connection refused", "host", r.Host, "error", err)
		http.Error(w, "clavis: "+http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		slog.Error("Connection refused", "host", r.Host, "error", err)
		http.Error(w, "clavis: "+http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	// After the 200 the client starts TLS.
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = conn.Close()
		return
	}
	decrypted.conns <- tls.Server(conn, config)
}

// serve answers a request itself when it is a token refresh, or fills its stubs and forwards it.
func (p *Proxy) serve(w http.ResponseWriter, r *http.Request, forward http.Handler) {
	answer, err := p.interceptTokenRefresh(r)
	if err != nil {
		blocked(w, r, err)
		return
	}
	if answer != nil {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(answer)
		return
	}
	release, err := p.handleRequest(r)
	defer release()
	if err != nil {
		blocked(w, r, err)
		return
	}
	forward.ServeHTTP(w, r)
}

// handleRequest swaps the stubs in req for their secrets. The returned function frees what the request holds
// in memory, once it is forwarded.
func (p *Proxy) handleRequest(req *http.Request) (release func(), err error) {
	release = func() {}
	host := store.HostOf(req.URL)
	logger := slog.With("method", req.Method, "host", host)

	// The secrets the request may use: known stubs, bound to the host.
	var secrets []store.Secret
	for _, stub := range findStubs(req) {
		sec, err := p.Store.GetSecretByStub(req.Context(), stub)
		if errors.Is(err, store.ErrNotFound) {
			logger.Warn("Unknown stub, left unfilled")
			continue
		}
		if err != nil {
			return release, fmt.Errorf("load secret: %w", err)
		}
		// A stub is worthless to any other host, so the request goes out unfilled.
		if req.URL.Scheme != "https" || !slices.Contains(sec.Hosts, host) {
			logger.Warn("Stub sent to unbound host, left unfilled", "secret", sec.Name)
			continue
		}
		secrets = append(secrets, sec)
	}
	if len(secrets) == 0 {
		return release, nil
	}

	// Read before the wait: the server notices a client that hangs up only once the body is consumed, and
	// a body in memory can be resent if the upstream connection drops.
	if release, err = p.bufferBody(req); err != nil {
		return release, fmt.Errorf("read request body: %w", err)
	}
	for _, sec := range secrets {
		decision := p.approve(req, sec)
		if err := p.auditDecision(req, sec.Name, decision); err != nil {
			return release, fmt.Errorf("approve secret %s: %w", sec.Name, err)
		}
	}

	// Nothing is decrypted or filled before every approval, so no dialog or audit entry can show a secret.
	for _, sec := range secrets {
		value, authorizationOnly, err := p.getSecretValue(req.Context(), sec)
		if err != nil {
			return release, fmt.Errorf("fill stub: %w", err)
		}
		fillStub(req, sec, value, authorizationOnly)
	}
	return release, nil
}

// getSecretValue returns what goes in place of a stub: the value of a static secret, or the access token of a login.
// authorizationOnly reports that the value may go only in the Authorization header.
func (p *Proxy) getSecretValue(ctx context.Context, sec store.Secret) (value string, authorizationOnly bool, err error) {
	if sec.Kind != store.KindOAuth {
		value, err := sec.Decrypt(p.Store.Vault())
		if err != nil {
			return "", false, fmt.Errorf("read secret: %w", err)
		}
		return string(value), false, nil
	}
	login, err := p.getValidLogin(ctx, sec)
	if err != nil {
		return "", false, fmt.Errorf("read login %s: %w", sec.Name, err)
	}
	// github.com echoes the URL of a logged-out request in its login redirect, which would hand the token back.
	return login.AccessToken, login.GitHub != nil, nil
}

// blocked logs why a request is blocked and answers the client with the status alone.
func blocked(w http.ResponseWriter, req *http.Request, err error) {
	status, level := http.StatusInternalServerError, slog.LevelError
	switch {
	case errors.Is(err, errDenied):
		status, level = http.StatusForbidden, slog.LevelInfo
	case errors.Is(err, errTimeout):
		status, level = http.StatusGatewayTimeout, slog.LevelInfo
	}
	slog.Log(req.Context(), level, "Request blocked", "method", req.Method, "host", req.URL.Host, "status", status, "error", err)
	// The client gets the status only. The cause stays in the log.
	http.Error(w, "clavis: "+http.StatusText(status), status)
}

// tlsConfig returns the TLS config for host: a certificate signed by the CA, one per host, kept until it nears expiry.
func (p *Proxy) tlsConfig(host string) (*tls.Config, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	v := p.Store.Vault()
	if v == nil {
		return nil, errors.New("database locked")
	}
	cert, err := v.SignCertficate(host)
	if err != nil {
		return nil, fmt.Errorf("sign certificate for %s: %w", host, err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// unlocked loads the keys through Unlock on the first connection. Later connections wait for that answer;
// a failed unlock is retried by the next connection.
func (p *Proxy) unlocked(ctx context.Context) error {
	p.unlockMu.Lock()
	defer p.unlockMu.Unlock()
	if p.Store.Vault() != nil {
		return nil
	}
	if err := p.Unlock(context.WithoutCancel(ctx)); err != nil {
		return err
	}
	if p.LockAfter > 0 {
		time.AfterFunc(p.LockAfter, func() {
			p.Store.SetVault(nil)
			dismiss := prompt.Notice("Clavis database locked")
			time.AfterFunc(10*time.Second, dismiss)
		})
	}
	return nil
}

// bufferBody reads a body of known length into memory and makes it replayable, while the budget allows;
// otherwise the body streams. The returned function gives the memory back to the budget.
func (p *Proxy) bufferBody(req *http.Request) (release func(), err error) {
	release = func() {}
	contentLength := req.ContentLength
	if req.Body == nil || req.Body == http.NoBody || contentLength < 0 || contentLength > maxBufferedBody {
		return release, nil
	}
	if p.buffered.Add(contentLength) > maxBufferedTotal {
		p.buffered.Add(-contentLength)
		return release, nil
	}
	release = func() { p.buffered.Add(-contentLength) }
	body := make([]byte, contentLength)
	if _, err := io.ReadFull(req.Body, body); err != nil {
		return release, err
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	return release, nil
}

// connListener is the inner server's listener: a channel instead of a port, fed by connect. It never closes.
type connListener struct{ conns chan net.Conn }

func (l *connListener) Accept() (net.Conn, error) { return <-l.conns, nil }
func (l *connListener) Close() error              { return nil }
func (l *connListener) Addr() net.Addr            { return &net.TCPAddr{} }
