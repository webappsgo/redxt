package dns

import (
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	krbgss "github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/spnego"
	mdns "github.com/miekg/dns"
)

const (
	gssTSIGAlgorithm = "gss-tsig."
	maxGSSContexts   = 1024
	maxGSSRounds     = 10
)

var errGSSContextUnavailable = errors.New("dns: GSS-TSIG context is unavailable")

// GSSAcceptorContext is one server-side GSS security context.
type GSSAcceptorContext interface {
	Accept([]byte) ([]byte, bool, error)
	Established() bool
	Expiry() time.Time
	PeerName() string
	MakeSignature([]byte) ([]byte, error)
	VerifySignature([]byte, []byte) error
	Close() error
}

// GSSAcceptorFactory creates an acceptor for a new RFC 3645 negotiation.
type GSSAcceptorFactory func() (GSSAcceptorContext, error)

type gssContextEntry struct {
	mu             sync.Mutex
	acceptor       GSSAcceptorContext
	negotiated     int
	expiresAt      time.Time
	established    bool
	deleteAfterUse bool
}

// GSSTSIGService handles RFC 3645 TKEY negotiation and GSS-TSIG MICs.
type GSSTSIGService struct {
	mu      sync.Mutex
	factory GSSAcceptorFactory
	entries map[string]*gssContextEntry
}

// NewGSSTSIGService creates a bounded context cache backed by the supplied
// Kerberos acceptor factory.
func NewGSSTSIGService(factory GSSAcceptorFactory) *GSSTSIGService {
	return &GSSTSIGService{factory: factory, entries: make(map[string]*gssContextEntry)}
}

// HandleTKEY processes an RFC 3645 GSS-API negotiation or RFC 2930 key deletion.
func (s *GSSTSIGService) HandleTKEY(request *mdns.Msg) *mdns.Msg {
	if request == nil {
		return new(mdns.Msg)
	}
	response := rcodeResponse(request, mdns.RcodeSuccess, false)
	if s == nil || s.factory == nil || request.Opcode != mdns.OpcodeQuery ||
		len(request.Question) != 1 || request.Question[0].Qtype != mdns.TypeTKEY {
		return rcodeResponse(request, mdns.RcodeFormatError, false)
	}
	tkey, ok := requestTKEY(request)
	if !ok {
		return rcodeResponse(request, mdns.RcodeFormatError, false)
	}
	keyName, err := canonicalName(tkey.Hdr.Name)
	if err != nil || keyName == "." || !strings.EqualFold(mdns.CanonicalName(request.Question[0].Name), keyName) {
		return rcodeResponse(request, mdns.RcodeFormatError, false)
	}
	inputToken, err := hex.DecodeString(tkey.Key)
	if err != nil {
		return rcodeResponse(request, mdns.RcodeFormatError, false)
	}
	otherData, err := hex.DecodeString(tkey.OtherData)
	if err != nil || int(tkey.KeySize) != len(inputToken) || int(tkey.OtherLen) != len(otherData) {
		return rcodeResponse(request, mdns.RcodeFormatError, false)
	}
	if tkey.Mode == 5 {
		if !strings.EqualFold(mdns.CanonicalName(tkey.Algorithm), gssTSIGAlgorithm) {
			return tkeyError(request, tkey, mdns.RcodeBadAlg)
		}
		entry, err := s.existingEntry(keyName)
		if err != nil {
			return tkeyError(request, tkey, mdns.RcodeBadKey)
		}
		entry.mu.Lock()
		if !entry.established || !entry.expiresAt.After(time.Now()) {
			entry.mu.Unlock()
			return tkeyError(request, tkey, mdns.RcodeBadKey)
		}
		entry.deleteAfterUse = true
		entry.mu.Unlock()
		response.Answer = []mdns.RR{copyTKEY(tkey)}
		response.SetTsig(keyName, gssTSIGAlgorithm, 300, time.Now().Unix())
		return response
	}
	if tkey.Mode != 3 {
		return tkeyError(request, tkey, mdns.RcodeBadMode)
	}
	if !strings.EqualFold(mdns.CanonicalName(tkey.Algorithm), gssTSIGAlgorithm) {
		return tkeyError(request, tkey, mdns.RcodeBadAlg)
	}
	entry, err := s.negotiationEntry(keyName)
	if err != nil {
		return tkeyError(request, tkey, mdns.RcodeServerFailure)
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.established && time.Now().Before(entry.expiresAt) {
		return tkeyError(request, tkey, mdns.RcodeBadName)
	}
	if entry.negotiated >= maxGSSRounds {
		s.removeEntry(keyName, entry)
		return tkeyError(request, tkey, mdns.RcodeBadKey)
	}
	entry.negotiated++
	output, continuing, err := acceptGSSAPIToken(entry.acceptor, inputToken)
	if err != nil {
		s.removeEntry(keyName, entry)
		return tkeyError(request, tkey, mdns.RcodeBadKey)
	}
	if len(output) > 65535 {
		s.removeEntry(keyName, entry)
		return tkeyError(request, tkey, mdns.RcodeBadKey)
	}
	answer := copyTKEY(tkey)
	answer.Algorithm = gssTSIGAlgorithm
	answer.Mode = 3
	answer.Error = mdns.RcodeSuccess
	answer.Inception = uint32(time.Now().Unix())
	answer.Key = hex.EncodeToString(output)
	answer.KeySize = uint16(len(output))
	answer.OtherData = ""
	answer.OtherLen = 0
	if continuing {
		answer.Expiration = uint32(time.Now().Add(5 * time.Minute).Unix())
		response.Answer = []mdns.RR{answer}
		return response
	}
	if !entry.acceptor.Established() || entry.acceptor.PeerName() == "" {
		s.removeEntry(keyName, entry)
		return tkeyError(request, tkey, mdns.RcodeBadKey)
	}
	entry.expiresAt = entry.acceptor.Expiry()
	if entry.expiresAt.IsZero() || !entry.expiresAt.After(time.Now()) {
		s.removeEntry(keyName, entry)
		return tkeyError(request, tkey, mdns.RcodeBadKey)
	}
	entry.established = true
	answer.Expiration = uint32(entry.expiresAt.Unix())
	if output == nil {
		response.Answer = []mdns.RR{copyTKEY(tkey)}
		response.SetTsig(keyName, gssTSIGAlgorithm, 300, time.Now().Unix())
		return response
	}
	response.Answer = []mdns.RR{answer}
	response.SetTsig(keyName, gssTSIGAlgorithm, 300, time.Now().Unix())
	return response
}

func acceptGSSAPIToken(acceptor GSSAcceptorContext, input []byte) ([]byte, bool, error) {
	var negotiation spnego.SPNEGOToken
	if err := negotiation.Unmarshal(input); err != nil {
		return acceptor.Accept(input)
	}
	var mechanismToken []byte
	switch {
	case negotiation.Init:
		for _, mechanism := range negotiation.NegTokenInit.MechTypes {
			if mechanism.Equal(krbgss.OIDKRB5.OID()) {
				mechanismToken = negotiation.NegTokenInit.MechTokenBytes
				break
			}
		}
	case negotiation.Resp:
		if negotiation.NegTokenResp.SupportedMech.Equal(krbgss.OIDKRB5.OID()) {
			mechanismToken = negotiation.NegTokenResp.ResponseToken
		}
	}
	if len(mechanismToken) == 0 {
		return nil, false, errors.New("SPNEGO token does not contain a supported Kerberos mechanism token")
	}
	output, continuing, err := acceptor.Accept(mechanismToken)
	if err != nil {
		return nil, false, err
	}
	state := spnego.NegStateAcceptCompleted
	if continuing {
		state = spnego.NegStateAcceptIncomplete
	}
	response := spnego.SPNEGOToken{
		Resp: true,
		NegTokenResp: spnego.NegTokenResp{
			NegState:      asn1.Enumerated(state),
			SupportedMech: krbgss.OIDKRB5.OID(),
			ResponseToken: output,
		},
	}
	encoded, err := response.Marshal()
	if err != nil {
		return nil, false, err
	}
	return encoded, continuing, nil
}

// Generate creates the GSS MIC for a DNS message's TSIG variables.
func (s *GSSTSIGService) Generate(message []byte, signature *mdns.TSIG) ([]byte, error) {
	entry, err := s.signatureEntry(signature, true)
	if err != nil {
		return nil, err
	}
	entry.mu.Lock()
	if !entry.expiresAt.After(time.Now()) {
		entry.mu.Unlock()
		return nil, errGSSContextUnavailable
	}
	mac, err := entry.acceptor.MakeSignature(message)
	deleteAfterUse := entry.deleteAfterUse
	entry.mu.Unlock()
	if deleteAfterUse && err == nil {
		s.remove(signatureKeyName(signature))
	}
	return mac, err
}

// Verify checks the GSS MIC before an authenticated DNS request is dispatched.
func (s *GSSTSIGService) Verify(message []byte, signature *mdns.TSIG) error {
	entry, err := s.establishedEntry(signature)
	if err != nil {
		return err
	}
	mac, err := hex.DecodeString(signature.MAC)
	if err != nil || len(mac) == 0 {
		return mdns.ErrAuth
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if !entry.expiresAt.After(time.Now()) {
		return errGSSContextUnavailable
	}
	return entry.acceptor.VerifySignature(message, mac)
}

// PeerName returns the established Kerberos principal for a TSIG context key.
func (s *GSSTSIGService) PeerName(keyName string) (string, bool) {
	canonical, err := canonicalName(keyName)
	if err != nil {
		return "", false
	}
	entry, err := s.existingEntry(canonical)
	if err != nil {
		return "", false
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if !entry.established || entry.deleteAfterUse || !entry.expiresAt.After(time.Now()) {
		return "", false
	}
	return entry.acceptor.PeerName(), true
}

func (s *GSSTSIGService) establishedEntry(signature *mdns.TSIG) (*gssContextEntry, error) {
	return s.signatureEntry(signature, false)
}

func (s *GSSTSIGService) signatureEntry(signature *mdns.TSIG, allowDeletion bool) (*gssContextEntry, error) {
	if s == nil || signature == nil || !strings.EqualFold(mdns.CanonicalName(signature.Algorithm), gssTSIGAlgorithm) {
		return nil, mdns.ErrKeyAlg
	}
	keyName, err := canonicalName(signature.Hdr.Name)
	if err != nil {
		return nil, errGSSContextUnavailable
	}
	entry, err := s.existingEntry(keyName)
	if err != nil {
		return nil, errGSSContextUnavailable
	}
	entry.mu.Lock()
	valid := entry.established && entry.expiresAt.After(time.Now()) && (allowDeletion || !entry.deleteAfterUse)
	entry.mu.Unlock()
	if !valid {
		return nil, errGSSContextUnavailable
	}
	return entry, nil
}

func (s *GSSTSIGService) existingEntry(keyName string) (*gssContextEntry, error) {
	s.mu.Lock()
	entry := s.entries[keyName]
	s.mu.Unlock()
	if entry == nil {
		return nil, errGSSContextUnavailable
	}
	return entry, nil
}

func (s *GSSTSIGService) negotiationEntry(keyName string) (*gssContextEntry, error) {
	s.mu.Lock()
	entries := make(map[string]*gssContextEntry, len(s.entries))
	for name, entry := range s.entries {
		entries[name] = entry
	}
	s.mu.Unlock()
	now := time.Now()
	for name, entry := range entries {
		entry.mu.Lock()
		expired := !entry.expiresAt.IsZero() && !entry.expiresAt.After(now)
		if expired {
			s.mu.Lock()
			if s.entries[name] == entry {
				delete(s.entries, name)
			}
			s.mu.Unlock()
			_ = entry.acceptor.Close()
		}
		entry.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry := s.entries[keyName]; entry != nil {
		return entry, nil
	}
	if len(s.entries) >= maxGSSContexts {
		return nil, errors.New("dns: GSS-TSIG context limit reached")
	}
	acceptor, err := s.factory()
	if err != nil || acceptor == nil {
		return nil, errGSSContextUnavailable
	}
	entry := &gssContextEntry{acceptor: acceptor, expiresAt: now.Add(5 * time.Minute)}
	s.entries[keyName] = entry
	return entry, nil
}

func (s *GSSTSIGService) remove(keyName string) {
	s.mu.Lock()
	entry := s.entries[keyName]
	delete(s.entries, keyName)
	s.mu.Unlock()
	if entry != nil {
		entry.mu.Lock()
		_ = entry.acceptor.Close()
		entry.mu.Unlock()
	}
}

func (s *GSSTSIGService) removeEntry(keyName string, entry *gssContextEntry) {
	s.mu.Lock()
	if s.entries[keyName] == entry {
		delete(s.entries, keyName)
	}
	s.mu.Unlock()
	_ = entry.acceptor.Close()
}

func signatureKeyName(signature *mdns.TSIG) string {
	if signature == nil {
		return ""
	}
	return mdns.CanonicalName(signature.Hdr.Name)
}

func requestTKEY(request *mdns.Msg) (*mdns.TKEY, bool) {
	var found *mdns.TKEY
	for _, record := range request.Extra {
		if record.Header().Rrtype == mdns.TypeOPT || record.Header().Rrtype == mdns.TypeTSIG {
			continue
		}
		tkey, ok := record.(*mdns.TKEY)
		if !ok || found != nil {
			return nil, false
		}
		found = tkey
	}
	return found, found != nil
}

func copyTKEY(source *mdns.TKEY) *mdns.TKEY {
	result := *source
	return &result
}

func tkeyError(request *mdns.Msg, source *mdns.TKEY, code int) *mdns.Msg {
	response := rcodeResponse(request, mdns.RcodeSuccess, false)
	answer := copyTKEY(source)
	answer.Error = uint16(code)
	answer.Key = ""
	answer.KeySize = 0
	answer.OtherData = ""
	answer.OtherLen = 0
	response.Answer = []mdns.RR{answer}
	return response
}
