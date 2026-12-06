package licensing

import (
	"context"
	"crypto/ed25519"
	"fmt"
)

// CryptoSigner abstracts Ed25519 signing custody so Owner API deployments can swap
// in-process key files for Cloud KMS, HashiCorp Vault Transit, or PKCS#11 HSM signers
// without changing licensing, CRL, or runtime-license issuance logic.
type CryptoSigner interface {
	KeyID() string
	PublicKey() ed25519.PublicKey
	SignBytes(ctx context.Context, msg []byte) ([]byte, error)
}

var _ CryptoSigner = (*Signer)(nil)

// SignBytes signs raw domain-separated bytes with this Signer's Ed25519 private key.
func (s *Signer) SignBytes(_ context.Context, msg []byte) ([]byte, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: signer not initialized", ErrInvalidKey)
	}
	return ed25519.Sign(s.privateKey, msg), nil
}
