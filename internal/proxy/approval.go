package proxy

import (
	"log/slog"
	"net/http"

	"clavisd/internal/prompt"
	"clavisd/internal/store"
)

// Decisions the proxy makes itself, next to the ones the user makes in the dialog.
const (
	sessionGrant prompt.Decision = "session-grant"
	promptFailed prompt.Decision = "prompt-failed"
)

func allowed(decision prompt.Decision) bool {
	return decision == prompt.AllowOnce || decision == prompt.AllowSession || decision == sessionGrant
}

// approve reuses a grant from this run of the daemon, or asks the user.
func (p *Proxy) approve(req *http.Request, sec store.Secret) prompt.Decision {
	// Checked before the dialog lock, so an open dialog never delays a granted secret.
	grant := sec.Name + " " + req.URL.Host
	if _, ok := p.grants.Load(grant); ok {
		return sessionGrant
	}

	p.dialog.Lock()
	defer p.dialog.Unlock()
	// The dialog this request waited behind may have granted it.
	if _, ok := p.grants.Load(grant); ok {
		return sessionGrant
	}
	decision, err := p.Ask(req.Context(), prompt.Request{
		Secret: sec.Name, Method: req.Method, Host: req.URL.Host, Path: req.URL.RequestURI(),
	})
	if err != nil {
		slog.Error("Ask for approval", "error", err)
		return promptFailed
	}
	if decision == prompt.AllowSession {
		p.grants.Store(grant, true)
	}
	return decision
}
