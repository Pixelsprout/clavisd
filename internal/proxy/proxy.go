// Package proxy intercepts HTTPS from the VM and swaps secret stubs for real secrets.
package proxy

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/elazarl/goproxy"

	"clavisd/internal/prompt"
	"clavisd/internal/store"
)

const (
	sessionGrant prompt.Decision = "session-grant"
	failed       prompt.Decision = "prompt-failed"
)

type Proxy struct {
	Store    *store.Store
	DBEK     []byte
	AuditKey []byte
	CA       tls.Certificate
	Ask      func(context.Context, prompt.Request) (prompt.Decision, error)
	// Transport reaches the real servers. Nil verifies them against the host's root CAs.
	Transport *http.Transport

	mu     sync.Mutex // one dialog at a time, and guards grants
	grants map[string]bool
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

// handle returns nil to forward the request, or the response that blocks it.
func (p *Proxy) handle(req *http.Request) *http.Response {
	ctx := req.Context()
	logger := slog.With("method", req.Method, "host", req.URL.Host)
	secrets, err := p.Store.ListSecrets(ctx)
	if err != nil {
		logger.Error("List secrets", "error", err)
		return reply(req, http.StatusInternalServerError, "clavis: internal error")
	}
	for _, sec := range secrets {
		if !contains(req, sec.Stub) {
			continue
		}
		// A stub is worthless to any other host, so the request goes out unfilled.
		// req.URL.Host is where the request really goes and whose certificate is verified.
		if req.URL.Scheme != "https" || !sec.Allows(req.URL.Host) {
			logger.Warn("Stub sent to unbound host, left unfilled", "secret", sec.Name)
			continue
		}
		decision := p.authorize(req, sec)
		logger.Info("Secret requested", "secret", sec.Name, "decision", decision)
		err := p.Store.AppendAudit(ctx, p.AuditKey, store.AuditEntry{
			At: time.Now().UTC(), Secret: sec.Name, Method: req.Method, URL: req.URL.String(), Decision: string(decision),
		})
		if err != nil {
			// No audit entry, no secret.
			logger.Error("Append audit entry", "error", err)
			return reply(req, http.StatusInternalServerError, "clavis: internal error")
		}
		switch decision {
		case prompt.AllowOnce, prompt.AllowSession, sessionGrant:
		case prompt.Timeout:
			return reply(req, http.StatusGatewayTimeout, "clavis: approval timed out")
		default:
			return reply(req, http.StatusForbidden, "denied by clavis")
		}
		value, err := sec.Decrypt(p.DBEK)
		if err != nil {
			logger.Error("Decrypt secret", "error", err)
			return reply(req, http.StatusInternalServerError, "clavis: internal error")
		}
		mapFields(req, func(s string) string { return strings.ReplaceAll(s, sec.Stub, string(value)) })
	}
	return nil
}

func (p *Proxy) authorize(req *http.Request, sec store.Secret) prompt.Decision {
	p.mu.Lock()
	defer p.mu.Unlock()
	grant := sec.Name + " " + req.URL.Host
	if p.grants[grant] {
		return sessionGrant
	}
	decision, err := p.Ask(req.Context(), prompt.Request{
		Secret: sec.Name, Method: req.Method, Host: req.URL.Host, Path: req.URL.RequestURI(),
	})
	if err != nil {
		slog.Error("Ask for approval", "error", err)
		return failed
	}
	if decision == prompt.AllowSession {
		if p.grants == nil {
			p.grants = map[string]bool{}
		}
		p.grants[grant] = true
	}
	return decision
}

func contains(req *http.Request, stub string) bool {
	found := false
	mapFields(req, func(s string) string {
		found = found || strings.Contains(s, stub)
		return s
	})
	return found
}

// mapFields applies fn to every place a stub is honoured: header values,
// Basic credentials and the query string. Bodies are never touched.
func mapFields(req *http.Request, fn func(string) string) {
	for _, values := range req.Header {
		for i, v := range values {
			encoded, isBasic := strings.CutPrefix(v, "Basic ")
			if raw, err := base64.StdEncoding.DecodeString(encoded); isBasic && err == nil {
				values[i] = "Basic " + base64.StdEncoding.EncodeToString([]byte(fn(string(raw))))
				continue
			}
			values[i] = fn(v)
		}
	}
	req.URL.RawQuery = fn(req.URL.RawQuery)
}

func reply(req *http.Request, status int, message string) *http.Response {
	return goproxy.NewResponse(req, goproxy.ContentTypeText, status, message+"\n")
}
