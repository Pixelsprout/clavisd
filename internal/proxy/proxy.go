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
	"time"

	"github.com/reznik99/clavisd/internal/crypto"
	"github.com/reznik99/clavisd/internal/oauth"
	"github.com/reznik99/clavisd/internal/prompt"
	"github.com/reznik99/clavisd/internal/store"
)

var (
	// errDenied means that the user refused, or that the dialog failed.
	errDenied = errors.New("denied")

	// errTimeout means that nobody answered the dialog in time.
	errTimeout = errors.New("approval timed out")

	// errClientGone means that the client gave up while its request waited for approval.
	errClientGone = errors.New("client gave up")
)

// maxBufferedBody is the largest request body kept in memory, the Anthropic API's own limit. Larger bodies stream.
const maxBufferedBody = 32 << 20

// Proxy is the state of the daemon. Set the exported fields, then call Handler once.
type Proxy struct {
	Store        *store.Store                // secrets and the audit log
	DBEK         []byte                      // decrypts secrets
	AuditKey     []byte                      // authenticates audit entries
	Transport    *http.Transport             // sends requests upstream; nil means direct connections with the system roots
	Providers    map[string]oauth.Provider   // where to refresh each login, by secret name
	CA           tls.Certificate             // signs the certificates that clients see
	certificates map[string]*tls.Certificate // the certificate of each host clients connected to, signed by the CA
	grants       sync.Map                    // secrets approved until restart, by name
	dialogMu     sync.Mutex                  // one dialog at a time
	refreshMu    sync.Mutex                  // one token refresh at a time
	certsMu      sync.Mutex                  // guards signed
	unlockMu     sync.Mutex                  // one unlock at a time
	// Unlock supplies DBEK, AuditKey and CA on the first connection; nil when they are set directly.
	Unlock func(context.Context) (dbek, auditKey []byte, ca tls.Certificate, err error)
	// Shows the approval dialog
	Ask func(context.Context, prompt.Request) (prompt.Decision, error)
}

// Handler returns the HTTP proxy that clients connect to.
func (p *Proxy) Handler() http.Handler {
	transport := p.Transport
	if transport == nil {
		transport = http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
	}
	errorLog := slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)

	// forward sends a request to its host and copies the answer back.
	forward := &httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.Out.URL.RawQuery = r.In.URL.RawQuery },
		Transport: transport,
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
	if err := p.handleRequest(r); err != nil {
		blocked(w, r, err)
		return
	}
	forward.ServeHTTP(w, r)
}

// handleRequest swaps the stubs in req for their secrets.
func (p *Proxy) handleRequest(req *http.Request) error {
	host := store.HostOf(req.URL)
	logger := slog.With("method", req.Method, "host", host)

	stubs := findStubs(req)
	if len(stubs) == 0 {
		return nil
	}
	// Read before the wait: the server notices a client that hangs up only once the body is consumed, and
	// a body in memory can be resent if the upstream connection drops.
	if err := bufferBody(req); err != nil {
		return fmt.Errorf("read request body: %w", err)
	}

	var approved []store.Secret
	for _, stub := range stubs {
		sec, err := p.Store.GetSecretByStub(req.Context(), stub)
		if errors.Is(err, store.ErrNotFound) {
			logger.Warn("Unknown stub, left unfilled")
			continue
		}
		if err != nil {
			return fmt.Errorf("load secret: %w", err)
		}
		// A stub is worthless to any other host, so the request goes out unfilled.
		if req.URL.Scheme != "https" || !slices.Contains(sec.Hosts, host) {
			logger.Warn("Stub sent to unbound host, left unfilled", "secret", sec.Name)
			continue
		}
		decision := p.approve(req, sec)
		if err := p.auditDecision(req, sec.Name, decision); err != nil {
			return fmt.Errorf("approve secret %s: %w", sec.Name, err)
		}
		approved = append(approved, sec)
	}

	// Nothing is decrypted or filled before every approval, so no dialog or audit entry can show a secret.
	for _, sec := range approved {
		value, err := p.getSecretValue(req.Context(), sec)
		if err != nil {
			return fmt.Errorf("fill stub: %w", err)
		}
		fillStub(req, sec, value)
	}
	return nil
}

// getSecretValue returns what goes in place of a stub: the value of a static secret, or the access token of a login.
func (p *Proxy) getSecretValue(ctx context.Context, sec store.Secret) (string, error) {
	if sec.Kind != store.KindOAuth {
		value, err := sec.Decrypt(p.DBEK)
		if err != nil {
			return "", fmt.Errorf("read secret: %w", err)
		}
		return string(value), nil
	}
	login, err := p.getValidLogin(ctx, sec)
	if err != nil {
		return "", fmt.Errorf("read login %s: %w", sec.Name, err)
	}
	return login.AccessToken, nil
}

// blocked logs why a request is blocked and answers the client with the status alone.
func blocked(w http.ResponseWriter, req *http.Request, err error) {
	status, level := http.StatusInternalServerError, slog.LevelError
	switch {
	case errors.Is(err, errDenied):
		status, level = http.StatusForbidden, slog.LevelInfo
	case errors.Is(err, errTimeout):
		status, level = http.StatusGatewayTimeout, slog.LevelInfo
	case errors.Is(err, errClientGone):
		level = slog.LevelDebug // nobody is there to read the answer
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
	p.certsMu.Lock()
	defer p.certsMu.Unlock()
	cert := p.certificates[host]
	if cert == nil || cert.Leaf.NotAfter.Before(time.Now().Add(time.Hour)) {
		var err error
		if cert, err = crypto.IssueCertificate(p.CA, host); err != nil {
			return nil, fmt.Errorf("sign certificate for %s: %w", host, err)
		}
		if p.certificates == nil {
			p.certificates = map[string]*tls.Certificate{}
		}
		p.certificates[host] = cert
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
	if p.DBEK != nil {
		return nil
	}
	dbek, auditKey, ca, err := p.Unlock(ctx)
	if err != nil {
		return err
	}
	p.DBEK, p.AuditKey, p.CA = dbek, auditKey, ca
	return nil
}

// bufferBody reads the body into memory and makes it replayable, unless it is too big. See handleRequest.
func bufferBody(req *http.Request) error {
	if req.Body == nil || req.Body == http.NoBody || req.ContentLength > maxBufferedBody {
		return nil
	}
	var buf bytes.Buffer
	if req.ContentLength > 0 {
		buf.Grow(int(req.ContentLength) + 1) //nolint:gosec // at most maxBufferedBody
	}
	if _, err := buf.ReadFrom(io.LimitReader(req.Body, maxBufferedBody+1)); err != nil {
		return err
	}
	if buf.Len() > maxBufferedBody {
		// A chunked body, too big to keep: what was read is put back in front of the rest.
		req.Body = io.NopCloser(io.MultiReader(&buf, req.Body))
		return nil
	}
	body := buf.Bytes()
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	req.ContentLength, req.TransferEncoding = int64(len(body)), nil
	return nil
}

// connListener is the inner server's listener: a channel instead of a port, fed by connect. It never closes.
type connListener struct{ conns chan net.Conn }

func (l *connListener) Accept() (net.Conn, error) { return <-l.conns, nil }
func (l *connListener) Close() error              { return nil }
func (l *connListener) Addr() net.Addr            { return &net.TCPAddr{} }
