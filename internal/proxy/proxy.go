// Package proxy intercepts HTTPS from the VM and swaps secret stubs for real secrets.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"

	"github.com/elazarl/goproxy"

	"clavisd/internal/prompt"
	"clavisd/internal/store"
)

var (
	// errDenied means that the user refused, or that the dialog failed.
	errDenied = errors.New("denied")

	// errTimeout means that nobody answered the dialog in time.
	errTimeout = errors.New("approval timed out")

	// errTokenResponse means that a token response cannot be parsed, so its tokens cannot be removed.
	errTokenResponse = errors.New("unreadable token response")
)

// Proxy is the state of the daemon. Set the exported fields, then call Handler.
type Proxy struct {
	Store     *store.Store                                                   // secrets and the audit log
	DBEK      []byte                                                         // decrypts secrets
	AuditKey  []byte                                                         // authenticates audit entries
	CA        tls.Certificate                                                // signs the certificates that the VM sees
	Ask       func(context.Context, prompt.Request) (prompt.Decision, error) // shows the approval dialog
	Transport *http.Transport                                                // reaches the real servers; nil uses the host's root CAs

	dialog sync.Mutex // one dialog at a time
	grants sync.Map   // "secret host" pairs approved until restart
}

// Handler returns the HTTP proxy that the VM connects to.
func (p *Proxy) Handler() http.Handler {
	gp := goproxy.NewProxyHttpServer()
	gp.Tr = p.Transport
	if gp.Tr == nil {
		gp.Tr = http.DefaultTransport.(*http.Transport).Clone()
		gp.Tr.Proxy = nil
	}
	// Every connection is decrypted: a stub can be in any request.
	mitm := &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: goproxy.TLSConfigFromCA(&p.CA)}
	gp.OnRequest().HandleConnectFunc(func(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		return mitm, host
	})
	gp.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		exchange, err := p.handleRequest(req)
		if err != nil {
			return req, refuse(req, err)
		}
		// The response hook needs the exchange to know that tokens come back.
		if exchange != nil {
			ctx.UserData = exchange
		}
		return req, nil
	})
	gp.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		exchange, isTokenRequest := ctx.UserData.(*tokenExchange)
		if !isTokenRequest || resp == nil {
			return resp
		}
		if err := p.keepTokens(ctx.Req, resp, exchange); err != nil {
			return refuse(ctx.Req, err)
		}
		return resp
	})
	return gp
}

// handleRequest swaps the stubs in req for their secrets. It returns the exchange if req is an OAuth token request.
func (p *Proxy) handleRequest(req *http.Request) (*tokenExchange, error) {
	host := store.HostOf(req.URL)
	logger := slog.With("method", req.Method, "host", host)

	for _, stub := range findStubs(req) {
		sec, err := p.Store.GetSecretByStub(req.Context(), stub)
		if errors.Is(err, store.ErrNotFound) {
			logger.Warn("Unknown stub, left unfilled")
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("load secret: %w", err)
		}
		// A stub is worthless to any other host, so the request goes out unfilled.
		if req.URL.Scheme != "https" || !slices.Contains(sec.Hosts, host) {
			logger.Warn("Stub sent to unbound host, left unfilled", "secret", sec.Name)
			continue
		}
		value, err := p.use(req, sec)
		if err != nil {
			return nil, fmt.Errorf("use secret %s: %w", sec.Name, err)
		}
		fillStub(req, stub, value)
	}

	exchange, err := p.openTokenExchange(req)
	if err != nil {
		return nil, fmt.Errorf("open token exchange: %w", err)
	}
	return exchange, nil
}

// use returns the value of sec, after the user approved this use and the audit log recorded it.
func (p *Proxy) use(req *http.Request, sec store.Secret) (string, error) {
	if err := p.record(req, sec.Name, p.approve(req, sec)); err != nil {
		return "", fmt.Errorf("approve: %w", err)
	}
	value, err := sec.Decrypt(p.DBEK)
	if err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}
	return string(value), nil
}

// refuse logs why a request is blocked and returns the response that the VM gets in its place.
func refuse(req *http.Request, err error) *http.Response {
	status, level := http.StatusInternalServerError, slog.LevelError
	switch {
	case errors.Is(err, errDenied):
		status, level = http.StatusForbidden, slog.LevelInfo
	case errors.Is(err, errTimeout):
		status, level = http.StatusGatewayTimeout, slog.LevelInfo
	case errors.Is(err, errTokenResponse):
		status = http.StatusBadGateway
	}
	slog.Log(req.Context(), level, "Request blocked", "method", req.Method, "host", req.URL.Host, "status", status, "error", err)
	// The VM gets the status only. The cause stays in the log on the host.
	return goproxy.NewResponse(req, goproxy.ContentTypeText, status, "clavis: "+http.StatusText(status)+"\n")
}
