package crypto

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"testing"
)

func TestOpenNeedsTheSameAssociatedData(t *testing.T) {
	key := make([]byte, KeySize)
	sealed, err := Seal(key, []byte("token"), []byte("github\napi.github.com"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := Open(key, sealed, []byte("github\napi.github.com"))
	if err != nil || !bytes.Equal(plaintext, []byte("token")) {
		t.Fatalf("Open = %q, %v", plaintext, err)
	}
	if _, err := Open(key, sealed, []byte("github\nevil.example")); err == nil {
		t.Fatal("Open succeeded with different associated data")
	}
}

func TestIssuedCertificateIsTrustedThroughTheCA(t *testing.T) {
	certPEM, keyPEM, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := IssueCertificate(ca, "api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{DNSName: "api.github.com", Roots: roots}); err != nil {
		t.Fatal(err)
	}
	if got := cert.Leaf.Subject.Organization; !slices.Equal(got, []string{"Clavis credential proxy"}) {
		t.Errorf("organization = %q", got)
	}
}
