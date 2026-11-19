// Package proxy intercepts HTTPS from the VM and swaps secret stubs for real secrets.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/elazarl/goproxy"

	"clavisd/internal/prompt"
	"clavisd/internal/store"
)

type Proxy struct {
	Store    *store.Store
	DBEK     []byte
	AuditKey []byte
	CA       tls.Certificate
	Ask      func(context.Context, prompt.Request) (prompt.Decision, error)
	// Transport reaches the real servers. Nil verifies them against the host's root CAs.
	Transport *http.Transport

	dialog sync.Mutex // one dialog at a time
	grants sync.Map   // "secret host" pairs approved until restart
}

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
	gp.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		return req, p.handle(req)
	})
	return gp
}

// handle fills the stubs in req. It returns nil to forward the request, or the response that blocks it.
func (p *Proxy) handle(req *http.Request) *http.Response {
	ctx := req.Context()
	logger := slog.With("method", req.Method, "host", req.URL.Host)

	for _, stub := range findStubs(req) {
		sec, err := p.Store.GetSecretByStub(ctx, stub)
		if errors.Is(err, store.ErrNotFound) {
			logger.Warn("Unknown stub, left unfilled")
			continue
		}
		if err != nil {
			logger.Error("Load secret", "error", err)
			return reply(req, http.StatusInternalServerError, "clavis: internal error")
		}
		logger := logger.With("secret", sec.Name)

		// A stub is worthless to any other host, so the request goes out unfilled.
		// req.URL.Host is where the request really goes and whose certificate is verified.
		if req.URL.Scheme != "https" || !sec.Allows(req.URL.Host) {
			logger.Warn("Stub sent to unbound host, left unfilled")
			continue
		}

		decision := p.approve(req, sec)
		logger.Info("Secret requested", "decision", decision)
		err = p.Store.AppendAudit(ctx, p.AuditKey, store.AuditEntry{
			At: time.Now().UTC(), Secret: sec.Name, Method: req.Method, URL: req.URL.String(), Decision: string(decision),
		})
		if err != nil {
			// No audit entry, no secret.
			logger.Error("Append audit entry", "error", err)
			return reply(req, http.StatusInternalServerError, "clavis: internal error")
		}
		if decision == prompt.Timeout {
			return reply(req, http.StatusGatewayTimeout, "clavis: approval timed out")
		}
		if !allowed(decision) {
			return reply(req, http.StatusForbidden, "denied by clavis")
		}

		value, err := sec.Decrypt(p.DBEK)
		if err != nil {
			logger.Error("Decrypt secret", "error", err)
			return reply(req, http.StatusInternalServerError, "clavis: internal error")
		}
		replaceStub(req, stub, string(value))
	}
	return nil
}

func reply(req *http.Request, status int, message string) *http.Response {
	return goproxy.NewResponse(req, goproxy.ContentTypeText, status, message+"\n")
}
