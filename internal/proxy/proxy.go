// Package proxy intercepts HTTPS from its clients and swaps secret stubs for real secrets.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/elazarl/goproxy"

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
)

// Proxy is the state of the daemon. Set the exported fields, then call Handler.
type Proxy struct {
	Store     *store.Store                                                   // secrets and the audit log
	DBEK      []byte                                                         // decrypts secrets
	AuditKey  []byte                                                         // authenticates audit entries
	CA        tls.Certificate                                                // signs the certificates that clients see
	Ask       func(context.Context, prompt.Request) (prompt.Decision, error) // shows the approval dialog
	Transport *http.Transport                                                // reaches the real servers; nil uses the host's root CAs
	Providers map[string]oauth.Provider                                      // where to refresh each login, by secret name
	// Unlock supplies DBEK, AuditKey and CA on the first connection, when they are not set already.
	Unlock func(context.Context) (dbek, auditKey []byte, ca tls.Certificate, err error)

	unlock sync.Mutex // one unlock at a time

	dialog  sync.Mutex                  // one dialog at a time
	grants  sync.Map                    // secrets approved until restart, by name
	refresh sync.Mutex                  // one token refresh at a time
	certs   sync.Mutex                  // guards signed
	signed  map[string]*tls.Certificate // the certificate of each host clients connected to, signed by the CA
}

// Handler returns the HTTP proxy that clients connect to.
func (p *Proxy) Handler() http.Handler {
	gp := goproxy.NewProxyHttpServer()
	gp.Tr = p.Transport
	if gp.Tr == nil {
		gp.Tr = http.DefaultTransport.(*http.Transport).Clone()
		gp.Tr.Proxy = nil
	}
	// Every connection is decrypted: a stub can be in any request.
	mitm := &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: p.tlsConfig}
	gp.OnRequest().HandleConnectFunc(func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		if err := p.unlocked(ctx.Req.Context()); err != nil {
			slog.Warn("Connection refused, database locked", "host", host, "error", err)
			return goproxy.RejectConnect, host
		}
		return mitm, host
	})
	gp.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		answer, err := p.interceptTokenRefresh(req)
		if err != nil {
			return req, blockedResponse(req, err)
		}
		if answer != nil {
			return req, answer
		}
		if err := p.handleRequest(req); err != nil {
			return req, blockedResponse(req, err)
		}
		return req, nil
	})
	return gp
}

// handleRequest swaps the stubs in req for their secrets.
func (p *Proxy) handleRequest(req *http.Request) error {
	host := store.HostOf(req.URL)
	logger := slog.With("method", req.Method, "host", host)

	var approved []store.Secret
	for _, stub := range findStubs(req) {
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

// blockedResponse logs why a request is blocked and returns the response that the client gets in its place.
func blockedResponse(req *http.Request, err error) *http.Response {
	status := http.StatusInternalServerError
	level := slog.LevelError
	switch {
	case errors.Is(err, errDenied):
		status, level = http.StatusForbidden, slog.LevelInfo
	case errors.Is(err, errTimeout):
		status, level = http.StatusGatewayTimeout, slog.LevelInfo
	}
	slog.Log(req.Context(), level, "Request blocked", "method", req.Method, "host", req.URL.Host, "status", status, "error", err)
	// The client gets the status only. The cause stays in the log.
	return goproxy.NewResponse(req, goproxy.ContentTypeText, status, "clavis: "+http.StatusText(status)+"\n")
}

// tlsConfig serves the decrypted connection to host with a certificate for it. One certificate per host
// lasts the process, short of its expiry.
func (p *Proxy) tlsConfig(host string, _ *goproxy.ProxyCtx) (*tls.Config, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	p.certs.Lock()
	defer p.certs.Unlock()
	cert := p.signed[host]
	if cert == nil || cert.Leaf.NotAfter.Before(time.Now().Add(time.Hour)) {
		var err error
		if cert, err = crypto.SignHost(p.CA, host); err != nil {
			return nil, fmt.Errorf("sign certificate for %s: %w", host, err)
		}
		if p.signed == nil {
			p.signed = map[string]*tls.Certificate{}
		}
		p.signed[host] = cert
	}
	return &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}, nil
}

// unlocked makes sure the keys are in memory, through Unlock on the first connection: that is when the
// user is asked. Connections that arrive meanwhile wait for the same answer; after a failure the next one
// asks again.
func (p *Proxy) unlocked(ctx context.Context) error {
	p.unlock.Lock()
	defer p.unlock.Unlock()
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
