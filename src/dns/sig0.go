package dns

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

var errInvalidSIG0 = errors.New("dns: invalid SIG(0) request signature")

// ParseSIG0KeyRecord parses and validates a registered public KEY RR.
func ParseSIG0KeyRecord(value string) (*mdns.KEY, error) {
	record, err := mdns.NewRR(strings.TrimSpace(value))
	if err != nil {
		return nil, errInvalidSIG0
	}
	key, ok := record.(*mdns.KEY)
	if !ok || (key.Protocol != 3 && key.Protocol != 255) {
		return nil, errInvalidSIG0
	}
	if _, err := sig0PublicKey(&key.DNSKEY); err != nil {
		return nil, errInvalidSIG0
	}
	return key, nil
}

// SIG0RequestSigner returns a transaction-signature signer and validates that
// at most one SIG RR is present, at the end of Additional, with type covered 0.
func SIG0RequestSigner(message *mdns.Msg) (string, bool) {
	if message == nil {
		return "", false
	}
	index := -1
	for position, record := range message.Extra {
		if record != nil && record.Header().Rrtype == mdns.TypeSIG {
			if index >= 0 || position != len(message.Extra)-1 {
				return "", false
			}
			index = position
		}
	}
	if index < 0 {
		return "", false
	}
	signature, ok := message.Extra[index].(*mdns.SIG)
	if !ok || signature.TypeCovered != 0 || signature.SignerName == "" {
		return "", false
	}
	return mdns.CanonicalName(signature.SignerName), true
}

// VerifySIG0RequestWire verifies an RFC 2931 request using its received wire
// KEY RR. The caller must separately authorize the signer for the UPDATE and
// provide the unmodified request wire image containing SIG(0).
func VerifySIG0RequestWire(message *mdns.Msg, key *mdns.KEY, now time.Time, wire []byte) error {
	if message == nil || key == nil || message.IsTsig() != nil || len(message.Extra) == 0 {
		return errInvalidSIG0
	}
	decoded := new(mdns.Msg)
	if len(wire) < 12 || decoded.Unpack(wire) != nil || decoded.Id != message.Id {
		return errInvalidSIG0
	}
	decodedCanonical, decodedErr := decoded.Pack()
	messageCanonical, messageErr := message.Pack()
	if decodedErr != nil || messageErr != nil || !bytes.Equal(decodedCanonical, messageCanonical) {
		return errInvalidSIG0
	}
	signerName, ok := SIG0RequestSigner(message)
	if !ok {
		return errInvalidSIG0
	}
	signature := message.Extra[len(message.Extra)-1].(*mdns.SIG)
	if signerName != mdns.CanonicalName(key.Hdr.Name) ||
		signature.Algorithm != key.Algorithm || signature.KeyTag != key.KeyTag() ||
		(key.Protocol != 3 && key.Protocol != 255) || !sig0ValidityPeriod(signature, now) {
		return errInvalidSIG0
	}
	publicKey, err := sig0PublicKey(&key.DNSKEY)
	if err != nil {
		return errInvalidSIG0
	}
	signatureBytes, err := base64.StdEncoding.DecodeString(signature.Signature)
	if err != nil {
		return errInvalidSIG0
	}
	data, err := sig0SignedDataWire(message, signature, wire)
	if err != nil {
		return errInvalidSIG0
	}
	if !verifySIG0(publicKey, signature.Algorithm, data, signatureBytes) {
		return errInvalidSIG0
	}
	return nil
}

func sig0SignedDataWire(message *mdns.Msg, signature *mdns.SIG, wire []byte) ([]byte, error) {
	if len(wire) < 12 || binary.BigEndian.Uint16(wire[10:12]) == 0 {
		return nil, errInvalidSIG0
	}
	unsigned, err := stripFinalSIG0(wire)
	if err != nil {
		return nil, err
	}
	prefix := make([]byte, 0, 512)
	append16 := func(value uint16) { prefix = append(prefix, byte(value>>8), byte(value)) }
	append32 := func(value uint32) {
		prefix = append(prefix, byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	}
	append16(signature.TypeCovered)
	prefix = append(prefix, signature.Algorithm, signature.Labels)
	append32(signature.OrigTtl)
	append32(signature.Expiration)
	append32(signature.Inception)
	append16(signature.KeyTag)
	name := make([]byte, 255)
	off, err := mdns.PackDomainName(mdns.CanonicalName(signature.SignerName), name, 0, nil, false)
	if err != nil {
		return nil, errInvalidSIG0
	}
	prefix = append(prefix, name[:off]...)
	return append(prefix, unsigned...), nil
}

func stripFinalSIG0(wire []byte) ([]byte, error) {
	if len(wire) < 12 {
		return nil, errInvalidSIG0
	}
	counts := [4]uint16{
		binary.BigEndian.Uint16(wire[4:6]), binary.BigEndian.Uint16(wire[6:8]),
		binary.BigEndian.Uint16(wire[8:10]), binary.BigEndian.Uint16(wire[10:12]),
	}
	offset := 12
	for range counts[0] {
		var err error
		offset, err = skipWireName(wire, offset)
		if err != nil || offset+4 > len(wire) {
			return nil, errInvalidSIG0
		}
		offset += 4
	}
	for section, count := range counts[1:] {
		for index := uint16(0); index < count; index++ {
			start := offset
			var err error
			offset, err = skipWireName(wire, offset)
			if err != nil || offset+10 > len(wire) {
				return nil, errInvalidSIG0
			}
			typeCode := binary.BigEndian.Uint16(wire[offset : offset+2])
			length := int(binary.BigEndian.Uint16(wire[offset+8 : offset+10]))
			offset += 10 + length
			if offset > len(wire) {
				return nil, errInvalidSIG0
			}
			if section == 2 && index == count-1 {
				if typeCode != mdns.TypeSIG || offset != len(wire) {
					return nil, errInvalidSIG0
				}
				unsigned := append([]byte(nil), wire[:start]...)
				binary.BigEndian.PutUint16(unsigned[10:12], counts[3]-1)
				return unsigned, nil
			}
		}
	}
	return nil, errInvalidSIG0
}

func skipWireName(wire []byte, offset int) (int, error) {
	for {
		if offset >= len(wire) {
			return 0, errInvalidSIG0
		}
		length := int(wire[offset])
		switch {
		case length == 0:
			return offset + 1, nil
		case length&0xc0 == 0xc0:
			if offset+1 >= len(wire) {
				return 0, errInvalidSIG0
			}
			return offset + 2, nil
		case length&0xc0 != 0 || length > 63 || offset+1+length > len(wire):
			return 0, errInvalidSIG0
		default:
			offset += length + 1
		}
	}
}

func sig0ValidityPeriod(signature *mdns.SIG, now time.Time) bool {
	nowSerial := uint32(now.UTC().Unix())
	return serialNumberGreater(nowSerial, signature.Inception-1) &&
		serialNumberGreater(signature.Expiration, nowSerial-1)
}

func sig0PublicKey(key *mdns.DNSKEY) (any, error) {
	encoded, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil {
		return nil, err
	}
	switch key.Algorithm {
	case mdns.RSASHA1, mdns.RSASHA1NSEC3SHA1, mdns.RSASHA256, mdns.RSASHA512:
		if len(encoded) == 0 {
			return nil, errInvalidSIG0
		}
		exponentLength, offset := int(encoded[0]), 1
		if exponentLength == 0 {
			if len(encoded) < 3 {
				return nil, errInvalidSIG0
			}
			exponentLength = int(encoded[1])<<8 | int(encoded[2])
			offset = 3
		}
		if exponentLength == 0 || len(encoded) <= offset+exponentLength {
			return nil, errInvalidSIG0
		}
		exponent := new(big.Int).SetBytes(encoded[offset : offset+exponentLength])
		modulus := new(big.Int).SetBytes(encoded[offset+exponentLength:])
		if !exponent.IsInt64() || exponent.Sign() <= 0 || modulus.Sign() <= 0 {
			return nil, errInvalidSIG0
		}
		return &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}, nil
	case mdns.ECDSAP256SHA256, mdns.ECDSAP384SHA384:
		curve := ecdsaCurve(key.Algorithm)
		if curve == nil || len(encoded) != 2*((curve.Params().BitSize+7)/8) {
			return nil, errInvalidSIG0
		}
		point := append([]byte{4}, encoded...)
		publicKey, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, errInvalidSIG0
		}
		return publicKey, nil
	case mdns.ED25519:
		if len(encoded) != ed25519.PublicKeySize {
			return nil, errInvalidSIG0
		}
		return ed25519.PublicKey(encoded), nil
	default:
		return nil, errInvalidSIG0
	}
}

func ecdsaCurve(algorithm uint8) elliptic.Curve {
	switch algorithm {
	case mdns.ECDSAP256SHA256:
		return elliptic.P256()
	case mdns.ECDSAP384SHA384:
		return elliptic.P384()
	default:
		return nil
	}
}

func verifySIG0(publicKey any, algorithm uint8, data, signature []byte) bool {
	var digest []byte
	var hash crypto.Hash
	switch algorithm {
	case mdns.RSASHA1, mdns.RSASHA1NSEC3SHA1:
		value := sha1.Sum(data)
		digest = value[:]
		hash = crypto.SHA1
	case mdns.RSASHA256, mdns.ECDSAP256SHA256:
		value := sha256.Sum256(data)
		digest = value[:]
		hash = crypto.SHA256
	case mdns.RSASHA512:
		value := sha512.Sum512(data)
		digest = value[:]
		hash = crypto.SHA512
	case mdns.ECDSAP384SHA384:
		value := sha512.Sum384(data)
		digest = value[:]
		hash = crypto.SHA384
	case mdns.ED25519:
		key, ok := publicKey.(ed25519.PublicKey)
		return ok && ed25519.Verify(key, data, signature)
	default:
		return false
	}
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(key, hash, digest, signature) == nil
	case *ecdsa.PublicKey:
		size := (key.Curve.Params().BitSize + 7) / 8
		if len(signature) != 2*size {
			return false
		}
		r, s := new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:])
		return ecdsa.Verify(key, digest, r, s)
	default:
		return false
	}
}
