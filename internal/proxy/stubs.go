package proxy

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/reznik99/clavisd/internal/store"
)

// findStubs returns the stubs in the header values, Basic credentials and query string of req.
func findStubs(req *http.Request) []string {
	var stubs []string
	for _, values := range req.Header {
		for _, value := range values {
			if credentials, ok := decodeBasic(value); ok {
				value = credentials
			}
			stubs = append(stubs, store.StubPattern.FindAllString(value, -1)...)
		}
	}
	stubs = append(stubs, store.StubPattern.FindAllString(req.URL.RawQuery, -1)...)
	slices.Sort(stubs)
	return slices.Compact(stubs)
}

// fillStub swaps the stub of sec for value in every place that findStubs searches, or only in the Authorization
// header when authorizationOnly is set.
func fillStub(req *http.Request, sec store.Secret, value string, authorizationOnly bool) {
	stubPattern := regexp.QuoteMeta(sec.Stub)
	if sec.Kind == store.KindOAuth {
		// A tool may hold a login as a JWT with the stub as its signature. The whole JWT is replaced then.
		stubPattern = `(?:[\w-]+\.[\w-]+\.)?` + stubPattern
	}
	pattern := regexp.MustCompile(stubPattern)
	for name, values := range req.Header {
		if authorizationOnly && name != "Authorization" {
			continue
		}
		for i, headerValue := range values {
			if credentials, ok := decodeBasic(headerValue); ok {
				credentials = pattern.ReplaceAllLiteralString(credentials, value)
				values[i] = "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
				continue
			}
			values[i] = pattern.ReplaceAllLiteralString(headerValue, value)
		}
	}
	if !authorizationOnly {
		req.URL.RawQuery = pattern.ReplaceAllLiteralString(req.URL.RawQuery, url.QueryEscape(value))
	}
}

// decodeBasic returns the "user:password" of a Basic credential.
func decodeBasic(header string) (string, bool) {
	encoded, ok := strings.CutPrefix(header, "Basic ")
	if !ok {
		return "", false
	}
	credentials, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", false // not base64, so not a Basic credential
	}
	return string(credentials), true
}
