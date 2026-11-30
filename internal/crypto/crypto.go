// Package crypto holds every primitive clavisd uses. It works on bytes only.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	KeySize = 32          // bytes in every key
	MACSize = sha256.Size // bytes in one audit MAC

	DBEKAAD  = "dbek"   // associated data for the wrapped DBEK
	CAKeyAAD = "ca-key" // associated data for the encrypted CA private key
)

// SecretAAD binds an encrypted secret to its name, stub, and ordered list of hosts.
func SecretAAD(name, stub string, hosts []string) []byte {
	return []byte(name + "\n" + stub + "\n" + strings.Join(hosts, ","))
}

// RandomBytes returns n bytes from the random source of the operating system.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}
	return b, nil
}

// KeyFromPassphrase turns a passphrase into a key with Argon2id. The parameters are the second set of RFC 9106.
func KeyFromPassphrase(passphrase, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, 3, 64*1024, 4, KeySize)
}

// SubKey gives each algorithm its own key, so the DBEK itself only ever encrypts.
func SubKey(key []byte, purpose string) ([]byte, error) {
	sub, err := hkdf.Key(sha256.New, key, nil, purpose, KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive %s key: %w", purpose, err)
	}
	return sub, nil
}

// Seal encrypts with AES-256-GCM. The result opens only with the same aad, so an edited or moved row fails.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("create AEAD: %w", err)
	}
	return aead.Seal(nil, nil, plaintext, aad), nil
}

// Open decrypts what Seal made. It fails if the key, the ciphertext or the aad differ.
func Open(key, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("create AEAD: %w", err)
	}
	plaintext, err := aead.Open(nil, nil, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return plaintext, nil
}

// ChainMAC covers the MAC of the previous entry, so a changed, removed or moved entry breaks every later MAC.
func ChainMAC(key, prev, entry []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(slices.Concat(prev, entry))
	return mac.Sum(nil)
}

// GenerateCA makes the CA that signs intercepted connections. Only clients of the proxy must trust it.
func GenerateCA() (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA serial: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Clavis interception CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("sign CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("encode CA key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// CA signs and caches the host certificates presented to proxy clients.
type CA struct {
	keyPair tls.Certificate
	mu      sync.Mutex
	hosts   map[string]*tls.Certificate
}

func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load CA: %w", err)
	}
	return &CA{keyPair: pair, hosts: make(map[string]*tls.Certificate)}, nil
}

// IssueCertificate returns a cached host certificate or signs a new one when it nears expiry.
func IssueCertificate(ca *CA, host string) (*tls.Certificate, error) {
	if ca == nil {
		return nil, errors.New("no signing CA loaded")
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if cert := ca.hosts[host]; cert != nil && !cert.Leaf.NotAfter.Before(time.Now().Add(time.Hour)) {
		return cert, nil
	}
	issuer, err := x509.ParseCertificate(ca.keyPair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"Clavis credential proxy"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	if ip := net.ParseIP(host); ip != nil {
		template.DNSNames, template.IPAddresses = nil, []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, ca.keyPair.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("sign certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	cert := &tls.Certificate{Certificate: [][]byte{der, ca.keyPair.Certificate[0]}, PrivateKey: key, Leaf: leaf}
	ca.hosts[host] = cert
	return cert, nil
}
