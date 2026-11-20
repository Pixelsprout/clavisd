package proxy

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"clavisd/internal/store"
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

// fillStub swaps stub for value in every place that findStubs searches.
func fillStub(req *http.Request, stub, value string) {
	for _, values := range req.Header {
		for i, headerValue := range values {
			if credentials, ok := decodeBasic(headerValue); ok {
				credentials = strings.ReplaceAll(credentials, stub, value)
				values[i] = "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
				continue
			}
			values[i] = strings.ReplaceAll(headerValue, stub, value)
		}
	}
	req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, stub, url.QueryEscape(value))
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
