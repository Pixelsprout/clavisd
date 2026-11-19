package proxy

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"

	"clavisd/internal/store"
)

// A stub is honoured in three places: header values, Basic credentials and the
// query string. Bodies are never read.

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

func replaceStub(req *http.Request, stub, secret string) {
	for _, values := range req.Header {
		for i, value := range values {
			if credentials, ok := decodeBasic(value); ok {
				credentials = strings.ReplaceAll(credentials, stub, secret)
				values[i] = "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
				continue
			}
			values[i] = strings.ReplaceAll(value, stub, secret)
		}
	}
	req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, stub, secret)
}

// decodeBasic returns the "user:password" of a Basic credential.
func decodeBasic(header string) (string, bool) {
	encoded, ok := strings.CutPrefix(header, "Basic ")
	if !ok {
		return "", false
	}
	credentials, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", false
	}
	return string(credentials), true
}
