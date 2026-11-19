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
		return promptFailed
	}
	if decision == prompt.AllowSession {
		if p.grants == nil {
			p.grants = map[string]bool{}
		}
		p.grants[grant] = true
	}
	return decision
}
