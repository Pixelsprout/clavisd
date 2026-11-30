// Package vault holds the keys for secret encryption, certificate signing and the audit log.
package vault

import (
	"crypto/tls"

	"github.com/reznik99/clavisd/internal/crypto"
)

type Vault struct {
	dbek     []byte
	auditKey []byte
	ca       *crypto.CA
}

// Open creates a vault from an unwrapped DBEK. To enable certificate signing,
// supply the CA certificate and its encrypted private key.
func Open(dbek, certPEM, sealedCAKey []byte) (*Vault, error) {
	auditKey, err := crypto.SubKey(dbek, "audit")
	if err != nil {
		return nil, err
	}
	v := &Vault{dbek: dbek, auditKey: auditKey}
	if certPEM != nil || sealedCAKey != nil {
		keyPEM, err := v.DecryptSecret(sealedCAKey, []byte(crypto.CAKeyAAD))
		if err != nil {
			return nil, err
		}
		defer clear(keyPEM)
		v.ca, err = crypto.ParseCA(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
	}
	return v, nil
}

// EncryptSecret returns ciphertext bound to the supplied associated data.
func (v *Vault) EncryptSecret(value, aad []byte) ([]byte, error) {
	return crypto.Seal(v.dbek, value, aad)
}

// DecryptSecret recovers the plaintext using the same associated data used for encryption.
func (v *Vault) DecryptSecret(sealed, aad []byte) ([]byte, error) {
	return crypto.Open(v.dbek, sealed, aad)
}

// SignCertficate returns a TLS certificate for host signed by the vault's CA.
func (v *Vault) SignCertficate(host string) (*tls.Certificate, error) {
	return crypto.IssueCertificate(v.ca, host)
}

// SignAuditLog returns the MAC that links entry to the previous audit record.
func (v *Vault) SignAuditLog(previousMAC, entry []byte) []byte {
	return crypto.ChainMAC(v.auditKey, previousMAC, entry)
}
