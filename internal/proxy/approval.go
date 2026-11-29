package proxy

import (
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/reznik99/clavisd/internal/prompt"
	"github.com/reznik99/clavisd/internal/store"
)

const (
	// sessionGrant is the decision for a secret that the user already allowed until restart.
	sessionGrant prompt.Decision = "session-grant"

	// promptFailed is the decision when the dialog cannot be shown.
	promptFailed prompt.Decision = "prompt-failed"
)

// approve reuses a grant from this run of the daemon, or asks the user. A grant covers the secret on
// every host it is bound to: the host list already says where it may go, so one answer is enough.
func (p *Proxy) approve(req *http.Request, sec store.Secret) prompt.Decision {
	// Checked before the dialog lock, so an open dialog never delays a granted secret.
	grant := sec.Name
	if _, ok := p.grants.Load(grant); ok {
		return sessionGrant
	}

	p.dialogMu.Lock()
	defer p.dialogMu.Unlock()
	// The dialog that this request waited behind may have granted it.
	if _, ok := p.grants.Load(grant); ok {
		return sessionGrant
	}
	decision := p.ask(req, fmt.Sprintf("Use secret %q?", sec.Name))
	if decision == prompt.AllowSession {
		p.grants.Store(grant, true)
	}
	return decision
}

// ask shows the dialog. The caller holds the dialog lock.
func (p *Proxy) ask(req *http.Request, question string) prompt.Decision {
	decision, err := p.Ask(req.Context(), prompt.Request{
		Question: question, Method: req.Method, Host: store.HostOf(req.URL), Path: req.URL.RequestURI(),
	})
	if err != nil {
		slog.Error("Ask for approval", "error", err)
		return promptFailed
	}
	return decision
}

// auditDecision writes a decision to the audit log. It returns an error unless the decision allows the request.
func (p *Proxy) auditDecision(req *http.Request, secret string, decision prompt.Decision) error {
	level := slog.LevelInfo
	if decision == sessionGrant {
		level = slog.LevelDebug // recurs on every request of the session, and the audit table has each one
	}
	slog.Log(req.Context(), level, "Decision", "secret", secret, "method", req.Method, "host", store.HostOf(req.URL), "decision", decision)
	// No audit entry, no secret.
	err := p.Store.AppendAudit(req.Context(), p.AuditKey, store.AuditEntry{
		At: time.Now().UTC(), Secret: secret, Method: req.Method, URL: req.URL.String(), Decision: string(decision),
	})
	if err != nil {
		return fmt.Errorf("append audit entry: %w", err)
	}
	switch decision {
	case prompt.AllowOnce, prompt.AllowSession, sessionGrant:
		return nil
	case prompt.Timeout:
		return errTimeout
	default:
		return errDenied
	}
}
