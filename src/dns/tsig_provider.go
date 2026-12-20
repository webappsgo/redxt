package dns

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"hash"
	"strings"

	mdns "github.com/miekg/dns"
)

// TSIGCredential contains one key's permitted algorithm and base64 secret.
type TSIGCredential struct {
	Algorithm string
	Secret    string
}

// TSIGSecretLookup resolves a canonical DNS key name to its credential.
// Implementations should reject revoked, expired, or ambiguous keys.
type TSIGSecretLookup func(keyName string) (TSIGCredential, error)

// DynamicTSIGProvider verifies and generates TSIG MACs using secrets resolved
// for each message, so key rotation and revocation do not depend on restarts.
type DynamicTSIGProvider struct {
	lookup TSIGSecretLookup
	gss    *GSSTSIGService
}

// NewDynamicTSIGProvider creates a provider backed by the current key store.
func NewDynamicTSIGProvider(lookup TSIGSecretLookup) *DynamicTSIGProvider {
	return &DynamicTSIGProvider{lookup: lookup}
}

// SetGSSTSIGService adds the RFC 3645 provider before the DNS service starts.
func (p *DynamicTSIGProvider) SetGSSTSIGService(service *GSSTSIGService) {
	if p != nil {
		p.gss = service
	}
}

// Generate calculates the TSIG HMAC for a message using the referenced key.
func (p *DynamicTSIGProvider) Generate(message []byte, signature *mdns.TSIG) ([]byte, error) {
	if signature != nil && canonicalTSIGAlgorithm(signature.Algorithm) == gssTSIGAlgorithm {
		if p == nil || p.gss == nil {
			return nil, errGSSContextUnavailable
		}
		return p.gss.Generate(message, signature)
	}
	if p == nil || p.lookup == nil || signature == nil {
		return nil, errors.New("dns: TSIG key lookup is unavailable")
	}
	credential, err := p.lookup(mdns.CanonicalName(signature.Hdr.Name))
	if err != nil {
		return nil, err
	}
	if canonicalTSIGAlgorithm(signature.Algorithm) != canonicalTSIGAlgorithm(credential.Algorithm) {
		return nil, mdns.ErrKeyAlg
	}
	secret, err := base64.StdEncoding.DecodeString(credential.Secret)
	if err != nil {
		secret, err = base64.RawStdEncoding.DecodeString(credential.Secret)
	}
	if err != nil || len(secret) == 0 {
		return nil, errors.New("dns: TSIG key material is invalid")
	}
	newHash, err := tsigHash(signature.Algorithm)
	if err != nil {
		return nil, err
	}
	hasher := hmac.New(newHash, secret)
	_, _ = hasher.Write(message)
	return hasher.Sum(nil), nil
}

// Verify checks the received MAC using constant-time comparison.
func (p *DynamicTSIGProvider) Verify(message []byte, signature *mdns.TSIG) error {
	if signature == nil {
		return errors.New("dns: TSIG signature is missing")
	}
	if canonicalTSIGAlgorithm(signature.Algorithm) == gssTSIGAlgorithm {
		if p == nil || p.gss == nil {
			return errGSSContextUnavailable
		}
		return p.gss.Verify(message, signature)
	}
	want, err := p.Generate(message, signature)
	if err != nil {
		return err
	}
	got, err := hex.DecodeString(signature.MAC)
	minimumMACLength := len(want) / 2
	if minimumMACLength < 10 {
		minimumMACLength = 10
	}
	if err != nil || len(got) < minimumMACLength || len(got) > len(want) || !hmac.Equal(got, want[:len(got)]) {
		return errors.New("dns: TSIG signature is invalid")
	}
	return nil
}

func tsigHash(algorithm string) (func() hash.Hash, error) {
	switch canonicalTSIGAlgorithm(algorithm) {
	case mdns.HmacSHA1:
		return sha1.New, nil
	case mdns.HmacSHA224:
		return sha256.New224, nil
	case mdns.HmacSHA256:
		return sha256.New, nil
	case mdns.HmacSHA384:
		return sha512.New384, nil
	case mdns.HmacSHA512:
		return sha512.New, nil
	case mdns.HmacMD5:
		return md5.New, nil
	default:
		return nil, mdns.ErrKeyAlg
	}
}

func canonicalTSIGAlgorithm(algorithm string) string {
	return mdns.Fqdn(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(algorithm)), "."))
}
