package dns

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestVerifySIG0Request(t *testing.T) {
	now := time.Date(2026, time.December, 17, 12, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := &mdns.KEY{DNSKEY: mdns.DNSKEY{
		Hdr:   mdns.RR_Header{Name: "dhcp.example.test.", Rrtype: mdns.TypeKEY, Class: mdns.ClassINET},
		Flags: 0, Protocol: 3, Algorithm: mdns.ED25519,
		PublicKey: base64.StdEncoding.EncodeToString(public),
	}}
	request := new(mdns.Msg)
	request.SetUpdate("example.test.")
	request.Ns = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{
		Name: "host.example.test.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60,
	}, A: []byte{192, 0, 2, 44}}}
	sig := &mdns.SIG{RRSIG: mdns.RRSIG{
		Hdr:         mdns.RR_Header{Name: ".", Rrtype: mdns.TypeSIG, Class: mdns.ClassANY},
		TypeCovered: 0, Algorithm: key.Algorithm, Inception: uint32(now.Add(-time.Minute).Unix()),
		Expiration: uint32(now.Add(time.Hour).Unix()), KeyTag: key.KeyTag(), SignerName: key.Hdr.Name,
	}}
	sig.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	request.Extra = []mdns.RR{sig}
	wire, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	wire = compressUpdateOwnerToQuestion(t, wire)
	data, err := sig0SignedDataWire(request, sig, wire)
	if err != nil {
		t.Fatalf("sig0SignedData: %v", err)
	}
	sig.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, data))
	wire, err = request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	wire = compressUpdateOwnerToQuestion(t, wire)
	request = roundTripDNSMessage(t, request)
	if err := VerifySIG0RequestWire(request, key, now, wire); err != nil {
		t.Fatalf("VerifySIG0RequestWire valid request: %v", err)
	}
	repackedWire, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySIG0RequestWire(request, key, now, repackedWire); err == nil {
		t.Fatal("VerifySIG0RequestWire accepted a repacked message instead of the signed wire image")
	}

	tampered := request.Copy()
	tampered.Ns[0].(*mdns.A).A = []byte{192, 0, 2, 45}
	if err := VerifySIG0RequestWire(tampered, key, now, wire); err == nil {
		t.Fatal("VerifySIG0Request accepted a modified UPDATE")
	}
	if err := VerifySIG0RequestWire(request, key, now.Add(2*time.Hour), wire); err == nil {
		t.Fatal("VerifySIG0Request accepted an expired signature")
	}
	if err := VerifySIG0RequestWire(request, key, now, wire[:len(wire)-1]); err == nil {
		t.Fatal("VerifySIG0RequestWire accepted a truncated wire image")
	}
}

func TestVerifySIG0SupportedAlgorithms(t *testing.T) {
	now := time.Date(2026, time.December, 17, 12, 0, 0, 0, time.UTC)
	algorithms := []uint8{
		mdns.RSASHA1, mdns.RSASHA1NSEC3SHA1, mdns.RSASHA256, mdns.RSASHA512,
		mdns.ECDSAP256SHA256, mdns.ECDSAP384SHA384, mdns.ED25519,
	}
	for _, algorithm := range algorithms {
		t.Run(mdns.AlgorithmToString[algorithm], func(t *testing.T) {
			key := &mdns.KEY{DNSKEY: mdns.DNSKEY{
				Hdr:      mdns.RR_Header{Name: "dhcp.example.test.", Rrtype: mdns.TypeKEY, Class: mdns.ClassINET},
				Protocol: 3, Algorithm: algorithm,
			}}
			bits := 2048
			switch algorithm {
			case mdns.ECDSAP256SHA256, mdns.ED25519:
				bits = 256
			case mdns.ECDSAP384SHA384:
				bits = 384
			}
			private, err := key.Generate(bits)
			if err != nil {
				t.Fatalf("generate key: %v", err)
			}
			request := new(mdns.Msg)
			request.SetUpdate("example.test.")
			request.Ns = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{
				Name: "host.example.test.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60,
			}, A: []byte{192, 0, 2, 44}}}
			signature := &mdns.SIG{RRSIG: mdns.RRSIG{
				Hdr:         mdns.RR_Header{Name: ".", Rrtype: mdns.TypeSIG, Class: mdns.ClassANY},
				TypeCovered: 0, Algorithm: algorithm, Inception: uint32(now.Add(-time.Minute).Unix()),
				Expiration: uint32(now.Add(time.Hour).Unix()), KeyTag: key.KeyTag(), SignerName: key.Hdr.Name,
			}}
			signature.Signature = base64.StdEncoding.EncodeToString(make([]byte, 512))
			request.Extra = []mdns.RR{signature}
			placeholder, err := request.Pack()
			if err != nil {
				t.Fatal(err)
			}
			data, err := sig0SignedDataWire(request, signature, placeholder)
			if err != nil {
				t.Fatalf("build signed data: %v", err)
			}
			signatureBytes, err := signSIG0TestData(private, algorithm, data)
			if err != nil {
				t.Fatalf("sign request: %v", err)
			}
			signature.Signature = base64.StdEncoding.EncodeToString(signatureBytes)
			wire, err := request.Pack()
			if err != nil {
				t.Fatal(err)
			}
			decoded := roundTripDNSMessage(t, request)
			if err := VerifySIG0RequestWire(decoded, key, now, wire); err != nil {
				t.Fatalf("verify generated signature: %v", err)
			}
		})
	}
}

func TestVerifySIG0DeterministicVector(t *testing.T) {
	now := time.Date(2026, time.December, 17, 12, 0, 0, 0, time.UTC)
	seed := []byte{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
		16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	key := &mdns.KEY{DNSKEY: mdns.DNSKEY{
		Hdr:      mdns.RR_Header{Name: "sig0-vector.example.", Rrtype: mdns.TypeKEY, Class: mdns.ClassINET},
		Protocol: 3, Algorithm: mdns.ED25519, PublicKey: base64.StdEncoding.EncodeToString(public),
	}}
	request := new(mdns.Msg)
	request.SetUpdate("example.test.")
	request.Id = 0x2931
	request.Ns = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{
		Name: "host.example.test.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60,
	}, A: []byte{192, 0, 2, 44}}}
	signature := &mdns.SIG{RRSIG: mdns.RRSIG{
		Hdr:       mdns.RR_Header{Name: ".", Rrtype: mdns.TypeSIG, Class: mdns.ClassANY},
		Algorithm: mdns.ED25519, Inception: uint32(now.Add(-time.Minute).Unix()),
		Expiration: uint32(now.Add(time.Hour).Unix()), KeyTag: key.KeyTag(), SignerName: key.Hdr.Name,
	}}
	signature.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	request.Extra = []mdns.RR{signature}
	wire, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	data, err := sig0SignedDataWire(request, signature, wire)
	if err != nil {
		t.Fatal(err)
	}
	signed := ed25519.Sign(private, data)
	if got := hex.EncodeToString(signed); got != "f087704dd5327ef882a506c42ab747dc766f40b73c8c22fc7b13b57007ca5bae8050d4d92c60e5d86f3fc5b36f262b7ba693354609e36e57e061647e05306504" {
		t.Fatalf("deterministic SIG(0) vector signature = %s", got)
	}
	signature.Signature = base64.StdEncoding.EncodeToString(signed)
	wire, err = request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	decoded := roundTripDNSMessage(t, request)
	if err := VerifySIG0RequestWire(decoded, key, now, wire); err != nil {
		t.Fatalf("verify deterministic SIG(0) vector: %v", err)
	}
}

func signSIG0TestData(private crypto.PrivateKey, algorithm uint8, data []byte) ([]byte, error) {
	var hash crypto.Hash
	var digest []byte
	switch algorithm {
	case mdns.RSASHA1, mdns.RSASHA1NSEC3SHA1:
		value := sha1.Sum(data)
		hash, digest = crypto.SHA1, value[:]
	case mdns.RSASHA256, mdns.ECDSAP256SHA256:
		value := sha256.Sum256(data)
		hash, digest = crypto.SHA256, value[:]
	case mdns.RSASHA512:
		value := sha512.Sum512(data)
		hash, digest = crypto.SHA512, value[:]
	case mdns.ECDSAP384SHA384:
		value := sha512.Sum384(data)
		hash, digest = crypto.SHA384, value[:]
	case mdns.ED25519:
		key, ok := private.(ed25519.PrivateKey)
		if !ok {
			return nil, errInvalidSIG0
		}
		return ed25519.Sign(key, data), nil
	default:
		return nil, errInvalidSIG0
	}
	switch key := private.(type) {
	case *rsa.PrivateKey:
		return rsa.SignPKCS1v15(rand.Reader, key, hash, digest)
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, key, digest)
		if err != nil {
			return nil, err
		}
		size := (key.Curve.Params().BitSize + 7) / 8
		result := make([]byte, size*2)
		r.FillBytes(result[:size])
		s.FillBytes(result[size:])
		return result, nil
	default:
		return nil, errInvalidSIG0
	}
}

func compressUpdateOwnerToQuestion(t *testing.T, wire []byte) []byte {
	t.Helper()
	ownerStart, err := skipWireName(wire, 12)
	if err != nil || ownerStart+4 > len(wire) {
		t.Fatalf("locate UPDATE zone question: %v", err)
	}
	ownerStart += 4
	ownerEnd, err := skipWireName(wire, ownerStart)
	if err != nil || ownerEnd > len(wire) {
		t.Fatalf("locate UPDATE owner: %v", err)
	}
	replacement := []byte{4, 'h', 'o', 's', 't', 0xc0, 0x0c}
	compressed := make([]byte, 0, len(wire)-(ownerEnd-ownerStart)+len(replacement))
	compressed = append(compressed, wire[:ownerStart]...)
	compressed = append(compressed, replacement...)
	compressed = append(compressed, wire[ownerEnd:]...)
	return compressed
}
