package dns

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDynamicTSIGProviderSignsAndVerifiesSupportedAlgorithms(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("dynamic TSIG shared secret"))
	expectedAlgorithm := ""
	provider := NewDynamicTSIGProvider(func(keyName string) (TSIGCredential, error) {
		if keyName != "update.example.test." {
			return TSIGCredential{}, errors.New("unexpected key name")
		}
		return TSIGCredential{Algorithm: expectedAlgorithm, Secret: secret}, nil
	})
	for _, algorithm := range []string{
		mdns.HmacSHA512, mdns.HmacSHA384, mdns.HmacSHA256,
		mdns.HmacSHA224, mdns.HmacSHA1, mdns.HmacMD5,
	} {
		t.Run(algorithm, func(t *testing.T) {
			expectedAlgorithm = algorithm
			message := new(mdns.Msg)
			message.SetUpdate("example.test.")
			message.SetTsig("update.example.test.", algorithm, 300, time.Now().Unix())
			wire, _, err := mdns.TsigGenerateWithProvider(message, provider, "", false)
			if err != nil {
				t.Fatalf("TsigGenerateWithProvider() error = %v", err)
			}
			if err := mdns.TsigVerifyWithProvider(wire, provider, "", false); err != nil {
				t.Fatalf("TsigVerifyWithProvider() error = %v", err)
			}
		})
	}
}

func TestDynamicTSIGProviderUsesCurrentSecretAndRejectsInvalidMAC(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("first secret"))
	provider := NewDynamicTSIGProvider(func(string) (TSIGCredential, error) {
		return TSIGCredential{Algorithm: "hmac-sha256", Secret: secret}, nil
	})
	message := new(mdns.Msg)
	message.SetUpdate("example.test.")
	message.SetTsig("update.example.test.", mdns.HmacSHA256, 300, time.Now().Unix())
	wire, _, err := mdns.TsigGenerateWithProvider(message, provider, "", false)
	if err != nil {
		t.Fatal(err)
	}
	secret = base64.StdEncoding.EncodeToString([]byte("rotated secret"))
	if err := mdns.TsigVerifyWithProvider(wire, provider, "", false); err == nil {
		t.Fatal("old message verified after the current secret changed")
	}
}

func TestDynamicTSIGProviderAcceptsRFC8945MinimumMACTruncation(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("truncation test secret"))
	provider := NewDynamicTSIGProvider(func(string) (TSIGCredential, error) {
		return TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	signature := &mdns.TSIG{
		Hdr:       mdns.RR_Header{Name: "update.example.test."},
		Algorithm: mdns.HmacSHA256,
	}
	want, err := provider.Generate([]byte("signed DNS message"), signature)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name      string
		macLength int
		valid     bool
	}{
		{name: "RFC minimum", macLength: 16, valid: true},
		{name: "below RFC minimum", macLength: 15},
		{name: "longer than digest", macLength: 33},
	} {
		t.Run(test.name, func(t *testing.T) {
			macLength := test.macLength
			if macLength <= len(want) {
				signature.MAC = hex.EncodeToString(want[:macLength])
			} else {
				signature.MAC = hex.EncodeToString(append(append([]byte(nil), want...), 0))
			}
			err := provider.Verify([]byte("signed DNS message"), signature)
			if test.valid && err != nil {
				t.Fatalf("Verify() rejected permitted truncation: %v", err)
			}
			if !test.valid && err == nil {
				t.Fatal("Verify() accepted an invalid MAC length")
			}
		})
	}
}

func TestDynamicTSIGProviderRejectsUnknownAlgorithmAndKey(t *testing.T) {
	provider := NewDynamicTSIGProvider(func(string) (TSIGCredential, error) {
		return TSIGCredential{}, errors.New("unknown key")
	})
	if _, err := provider.Generate(nil, &mdns.TSIG{Hdr: mdns.RR_Header{Name: "missing.example.test."}, Algorithm: mdns.HmacSHA256}); err == nil {
		t.Fatal("unknown key generated a MAC")
	}
	if _, err := tsigHash("hmac-unknown."); !errors.Is(err, mdns.ErrKeyAlg) {
		t.Fatalf("unknown algorithm error = %v", err)
	}
}
