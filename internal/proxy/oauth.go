package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"clavisd/internal/store"
)

// maxTokenBody is far above the size of a real token request or response.
const maxTokenBody = 64 << 10

var (
	// tokenKinds maps each token field of a token response to the name suffix of its secret.
	tokenKinds = map[string]string{"access_token": "access", "refresh_token": "refresh", "id_token": "id"}

	// notNameChars matches what a host has and a secret name must not have.
	notNameChars = regexp.MustCompile(`[^a-z0-9]+`)

	// jsonEscaper makes a token safe inside a JSON string.
	jsonEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)
)

// tokenExchange is one OAuth token request, kept until its response arrives.
type tokenExchange struct {
	request *http.Request // the request before any stub is filled, for the dialog and the audit log
	refresh bool          // the request carried a stored refresh token, so the response is not a new login
}

// openTokenExchange returns nil unless req is an OAuth token request. It fills in a refresh token if req has one.
func (p *Proxy) openTokenExchange(req *http.Request) (*tokenExchange, error) {
	// The size is checked first, so a long body is never read.
	if req.Method != http.MethodPost || req.URL.Scheme != "https" || req.ContentLength <= 0 || req.ContentLength > maxTokenBody {
		return nil, nil
	}
	body, err := readBody(req.Body)
	if err != nil {
		return nil, fmt.Errorf("read request body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	isForm := strings.HasPrefix(req.Header.Get("Content-Type"), "application/x-www-form-urlencoded")
	if !hasGrantType(body, isForm) {
		return nil, nil
	}
	exchange := &tokenExchange{request: req.Clone(req.Context())}

	stub := string(store.StubPattern.Find(body))
	if stub == "" {
		return exchange, nil // no refresh token, so this is a new login
	}
	sec, err := p.Store.GetSecretByStub(req.Context(), stub)
	if errors.Is(err, store.ErrNotFound) {
		return exchange, nil // an unknown stub is left unfilled
	}
	if err != nil {
		return nil, fmt.Errorf("load secret: %w", err)
	}
	// A refresh token is bound to its token URL. Another URL of the host could store the body and show it later.
	if !slices.Contains(sec.Hosts, store.HostOf(req.URL)+req.URL.Path) {
		return exchange, nil
	}

	if err := p.record(req, sec.Name, p.approve(req, sec)); err != nil {
		return nil, fmt.Errorf("approve secret %s: %w", sec.Name, err)
	}
	token, err := sec.Decrypt(p.DBEK)
	if err != nil {
		return nil, fmt.Errorf("fill refresh token: %w", err)
	}
	encoded := jsonEscaper.Replace(string(token))
	if isForm {
		encoded = url.QueryEscape(string(token))
	}
	body = bytes.ReplaceAll(body, []byte(stub), []byte(encoded))
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	exchange.refresh = true
	return exchange, nil
}

// hasGrantType reports whether body is a token request: a form or JSON object with a grant_type field (RFC 6749).
func hasGrantType(body []byte, isForm bool) bool {
	// Almost every other body fails this cheap check, and is not parsed.
	if !bytes.Contains(body, []byte("grant_type")) {
		return false
	}
	if isForm {
		fields, err := url.ParseQuery(string(body))
		if err != nil {
			return false // not a form, so not a token request
		}
		return fields.Has("grant_type")
	}
	var fields struct {
		GrantType string `json:"grant_type"`
	}
	if err := json.Unmarshal(body, &fields); err != nil {
		return false // not a JSON object, so not a token request
	}
	return fields.GrantType != ""
}

// keepTokens stores the tokens of a token response and leaves stubs in resp. On an error, the caller must block resp.
func (p *Proxy) keepTokens(resp *http.Response, exchange *tokenExchange) error {
	req := exchange.request
	if resp.StatusCode >= http.StatusMultipleChoices {
		return nil // a redirect or an error holds no tokens
	}
	body, err := readBody(resp.Body)
	if err != nil {
		return fmt.Errorf("%w: %w", errTokenResponse, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return fmt.Errorf("%w: %w", errTokenResponse, err)
	}
	tokens := map[string]string{} // token field to token
	for field := range tokenKinds {
		var token string
		// A field that is absent or not a string holds no token.
		if err := json.Unmarshal(fields[field], &token); err == nil && token != "" {
			tokens[field] = token
		}
	}
	if len(tokens) == 0 {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return nil
	}

	host := store.HostOf(req.URL)
	login := "oauth-" + notNameChars.ReplaceAllString(host, "-")
	if !exchange.refresh {
		// A new login always asks. A grant from an earlier dialog never stores a login.
		p.dialog.Lock()
		decision := p.ask(req, fmt.Sprintf("Store a new login as %q?", login))
		p.dialog.Unlock()
		if err := p.record(req, login, decision); err != nil {
			return fmt.Errorf("approve login %s: %w", login, err)
		}
	}

	for field, token := range tokens {
		// A refresh token goes only to the URL that issued it. The path has a slash, so this never equals a bare host.
		hosts := []string{host}
		if field == "refresh_token" {
			hosts = []string{host + req.URL.Path}
		}
		visible, secret := splitJWT(token)
		stub, err := p.Store.AddSecretOAuth(req.Context(), p.DBEK, login+"-"+tokenKinds[field], hosts, []byte(secret))
		if err != nil {
			return fmt.Errorf("save %s: %w", field, err)
		}
		fields[field], err = json.Marshal(visible + stub)
		if err != nil {
			return fmt.Errorf("encode %s: %w", field, err)
		}
	}
	body, err = json.Marshal(fields)
	if err != nil {
		return fmt.Errorf("encode token response: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return nil
}

// splitJWT returns the header and payload of a JWT, then its signature. Any other token is secret as a whole.
func splitJWT(token string) (visible, secret string) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[2] == "" {
		return "", token
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", token // the first part is not base64url, so this is not a JWT
	}
	var fields struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(header, &fields); err != nil || fields.Alg == "" {
		return "", token // every JWT header names its algorithm (RFC 7515)
	}
	// Tools read the header and payload, and both are useless without the signature.
	return parts[0] + "." + parts[1] + ".", parts[2]
}

// readBody reads a whole body of at most maxTokenBody bytes, and closes it.
func readBody(body io.ReadCloser) (_ []byte, err error) {
	defer func() { err = errors.Join(err, body.Close()) }()
	data, err := io.ReadAll(io.LimitReader(body, maxTokenBody+1))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	if len(data) > maxTokenBody {
		return nil, fmt.Errorf("body is larger than %d bytes", maxTokenBody)
	}
	return data, nil
}
