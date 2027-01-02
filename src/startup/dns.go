package startup

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bodgit/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/types"
	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/cache"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/store"
	userservice "github.com/webappsgo/redxt/src/service"
)

// startDNS binds the core Do53 UDP/TCP service after the users database is
// ready, so authoritative answers read the same org-owned records as the API.
func (s *Server) startDNS() error {
	if !s.Config.DNS.Enabled {
		s.Log.Warnf("Core DNS listener is disabled")
		unregisterDNSForwarderHealthChecks()
		s.closeDNSPrebound()
		return nil
	}
	if s.UsersDB == nil {
		s.closeDNSPrebound()
		return nil
	}
	rootHints := dns.NewRootHintsManager()

	authoritative := dns.NewAuthoritative(s.UsersDB)
	if err := s.configureDNSDnstap(authoritative, s.Config.DNS.Dnstap); err != nil {
		return fmt.Errorf("startup: configure DNS dnstap: %w", err)
	}
	queryLogStore := store.New(s.UsersDB)
	queryLogRetention := time.Duration(s.Config.DNS.QueryLogRetentionDays) * 24 * time.Hour
	authoritative.SetQueryAuditHandler(func(ctx context.Context, event dns.QueryAuditEvent) {
		attrs := []slog.Attr{
			slog.String("client_ip", event.ClientIP),
			slog.String("qname", event.QName), slog.String("qtype", event.QType),
			slog.String("qclass", event.QClass), slog.String("transport", event.Transport),
			slog.String("rcode", event.RCode), slog.Int("answer_count", event.AnswerCount),
			slog.Any("answers", event.Answer), slog.String("policy_hit", event.PolicyHit),
			slog.Int64("latency_us", event.LatencyUS),
		}
		s.Log.Protocol("dns", "queries", slog.LevelInfo, "DNS query completed", attrs...)
		if event.RCode != "NOERROR" {
			s.Log.Protocol("dns", "query-errors", slog.LevelWarn, "DNS query returned an error response", attrs...)
		}
		if event.ZoneID == 0 {
			s.Log.Protocol("dns", "resolver", slog.LevelInfo, "recursive DNS query completed", attrs...)
		}
		if err := queryLogStore.RecordDNSQuery(ctx, event, queryLogRetention); err != nil {
			s.Log.Warnf("DNS query audit write failed")
		}
	})
	authoritative.SetDNSClientCertificateAuthenticator(func(ctx context.Context, fingerprint string) (string, bool, error) {
		return database.FindDNSClientCredentialByDoTCertificate(ctx, s.ServerDB, fingerprint)
	})
	forwarders, forwarderErr := configuredDNSForwarders(s.Config.DNS.Forwarders)
	if forwarderErr != nil {
		return fmt.Errorf("startup: configure DNS forwarders: %w", forwarderErr)
	}
	iterativeResolver := dns.NewIterativeResolver(rootHints, forwarders...)
	conditionalForwarders, err := configuredConditionalDNSForwarders(context.Background(), s.ServerDB)
	if err != nil {
		return fmt.Errorf("startup: configure conditional DNS forwarders: %w", err)
	}
	if err := iterativeResolver.SetConditionalForwardRules(conditionalForwarders); err != nil {
		return fmt.Errorf("startup: validate conditional DNS forwarders: %w", err)
	}
	clientGroupForwarders, err := configuredDNSClientGroupForwarders(context.Background(), s.ServerDB)
	if err != nil {
		return fmt.Errorf("startup: configure DNS client-group forwarders: %w", err)
	}
	if err := iterativeResolver.SetClientGroupForwardRules(clientGroupForwarders); err != nil {
		return fmt.Errorf("startup: validate DNS client-group forwarders: %w", err)
	}
	negativeTrustAnchors, err := configuredDNSNegativeTrustAnchors(s.Config.DNS.Recursion.NegativeTrustAnchors)
	if err != nil {
		return fmt.Errorf("startup: configure DNSSEC negative trust anchors: %w", err)
	}
	if _, err := iterativeResolver.SetNegativeTrustAnchors(negativeTrustAnchors); err != nil {
		return fmt.Errorf("startup: configure DNSSEC negative trust anchors: %w", err)
	}
	authoritative.SetRecursiveResolver(iterativeResolver.Resolve, s.makeDNSRecursionACL(s.Config.DNS.Recursion))
	authoritative.SetRecursiveCachePolicy(iterativeResolver.RecursiveCacheAllowed)
	installationValue, installationVersion, _, secretErr := database.GetSecret(context.Background(), s.ServerDB, security.SecretInstallation)
	if secretErr != nil {
		return fmt.Errorf("startup: read DNS cookie root secret: %w", secretErr)
	}
	installationSecret, secretErr := security.DecodeSecret(security.SecretInstallation, installationValue, installationVersion)
	if secretErr != nil {
		return fmt.Errorf("startup: decode DNS cookie root secret: %w", secretErr)
	}
	dnsCookieSecret, secretErr := installationSecret.Derive("dns.server_cookie.rfc9018", 16)
	if secretErr != nil {
		return fmt.Errorf("startup: derive DNS cookie secret: %w", secretErr)
	}
	if secretErr = authoritative.SetDNSCookieSecret(dnsCookieSecret); secretErr != nil {
		return fmt.Errorf("startup: configure DNS cookie secret: %w", secretErr)
	}
	tsigs := store.New(s.UsersDB)
	authoritative.SetDNSSECKeySource(func(ctx context.Context, zone dns.Zone) ([]dns.SigningKey, error) {
		storedKeys, err := tsigs.DNSSECKeysByZone(ctx, zone.ID)
		if err != nil {
			s.Log.Protocol("dns", "dnssec", slog.LevelError, "DNSSEC key lookup failed", slog.String("zone", zone.Name))
			return nil, errors.New("startup: DNSSEC keys are unavailable")
		}
		keys := make([]dns.SigningKey, 0, len(storedKeys))
		checkedAt := time.Now().UTC()
		for _, stored := range storedKeys {
			if stored.State == "retired" {
				if stored.RetiredAt == nil {
					continue
				}
				cacheTTL := zone.DefaultTTL
				if zone.SOATTL > cacheTTL {
					cacheTTL = zone.SOATTL
				}
				if zone.MaxRecordTTL > cacheTTL {
					cacheTTL = zone.MaxRecordTTL
				}
				retainedUntil := stored.RetiredAt.Add(dns.DNSSECSignatureValidity + time.Duration(cacheTTL)*time.Second)
				if !checkedAt.Before(retainedUntil) {
					continue
				}
			} else if stored.State != "active" && stored.State != "published" {
				continue
			}
			public := &mdns.DNSKEY{Hdr: mdns.RR_Header{Name: zone.Name, Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET, Ttl: zone.DefaultTTL}, Flags: stored.Flags, Protocol: 3, Algorithm: stored.Algorithm, PublicKey: stored.PublicKey}
			entry := dns.SigningKey{Public: public, Role: stored.Role}
			if stored.State == "active" {
				if s.EncryptionKeys == nil {
					s.Log.Protocol("dns", "dnssec", slog.LevelError, "DNSSEC encryption keys are unavailable", slog.String("zone", zone.Name))
					return nil, errors.New("startup: DNSSEC encryption keys are unavailable")
				}
				privateText, decryptErr := s.EncryptionKeys.DecryptString(stored.PrivateKeyEncrypted)
				if decryptErr != nil {
					s.Log.Protocol("dns", "dnssec", slog.LevelError, "DNSSEC private key could not be decrypted", slog.String("zone", zone.Name))
					return nil, errors.New("startup: DNSSEC private key cannot be decrypted")
				}
				private, parseErr := public.ReadPrivateKey(strings.NewReader(privateText), "")
				if parseErr != nil {
					s.Log.Protocol("dns", "dnssec", slog.LevelError, "DNSSEC private key is invalid", slog.String("zone", zone.Name))
					return nil, errors.New("startup: DNSSEC private key is invalid")
				}
				signer, ok := private.(crypto.Signer)
				if !ok {
					s.Log.Protocol("dns", "dnssec", slog.LevelError, "DNSSEC private key cannot sign", slog.String("zone", zone.Name))
					return nil, errors.New("startup: DNSSEC private key cannot sign")
				}
				entry.Private = signer
			}
			keys = append(keys, entry)
		}
		return keys, nil
	})
	rateStore := middleware.RateLimitStore(s.rateLimitMemory)
	distributedRateStore := false
	if counter, ok := s.healthCache.(cache.WindowCounter); ok {
		rateStore = middleware.NewCacheRateLimitStore(counter)
		distributedRateStore = true
	}
	var rateStoreFallback atomic.Bool
	authoritative.SetUpdateRateLimiter(func(remoteIP, zoneName string) bool {
		limit := s.Config.Server.RateLimit.Write
		if rateStore == nil || limit.Requests < 1 || limit.Window.Duration() <= 0 {
			return false
		}
		window := limit.Window.Duration()
		identifier := remoteIP + "|" + zoneName
		decision, err := rateStore.Allow(identifier, middleware.BucketWrite, limit.Requests, window, time.Now())
		if err == nil {
			if rateStoreFallback.Swap(false) {
				s.Log.Infof("DNS UPDATE rate-limit store recovered")
			}
			return decision.Allowed
		}
		if !rateStoreFallback.Swap(true) {
			message := "DNS UPDATE rate-limit store unavailable; failing closed: %v"
			if distributedRateStore && s.rateLimitMemory != nil {
				message = "DNS UPDATE rate-limit store unavailable; enforcing local counters: %v"
			}
			s.Log.Warnf(message, err)
		}
		if s.rateLimitMemory == nil || !distributedRateStore {
			return false
		}
		decision, fallbackErr := s.rateLimitMemory.Allow(identifier, middleware.BucketWrite, limit.Requests, window, time.Now())
		return fallbackErr == nil && decision.Allowed
	})
	authoritative.SetZoneTransferPeerAuthorizer(func(ctx context.Context, keyName, zoneName, peerIP string) (bool, error) {
		return userservice.AuthorizeZoneTransfer(ctx, tsigs, keyName, zoneName, peerIP, time.Now().UTC())
	})
	authoritative.SetNotifyHandler(func(ctx context.Context, keyName, zoneName string) (bool, error) {
		zone, allowed, err := userservice.AuthorizeTSIGSecondaryNotify(ctx, tsigs, keyName, zoneName, time.Now().UTC())
		if err != nil || !allowed {
			s.Log.Protocol("dns", "notify", slog.LevelWarn, "DNS NOTIFY was rejected", slog.String("zone", zoneName))
			return false, err
		}
		if err := tsigs.RequestSecondaryZoneTransfer(ctx, zone.ID); err != nil {
			s.Log.Protocol("dns", "notify", slog.LevelError, "DNS NOTIFY could not queue a transfer", slog.String("zone", zoneName))
			return false, err
		}
		if s.scheduler != nil {
			if err := s.scheduler.RunNow("dns_secondary_sync"); err != nil && !errors.Is(err, scheduler.ErrTaskRunning) {
				s.Log.Protocol("dns", "notify", slog.LevelError, "DNS NOTIFY could not start secondary synchronization", slog.String("zone", zoneName))
				return false, err
			}
		}
		s.Log.Protocol("dns", "notify", slog.LevelInfo, "DNS NOTIFY accepted", slog.String("zone", zoneName))
		return true, nil
	})
	authoritative.SetZoneTransferAuditHandler(func(remoteIP, keyName, zoneName, outcome string) {
		result, severity := logging.ResultFailure, logging.SeverityWarn
		actor := logging.AuditActor{Type: "anonymous", IP: remoteIP}
		if keyName != "" {
			actor = logging.AuditActor{Type: logging.ActorToken, ID: keyName, IP: remoteIP}
		}
		if outcome == "completed" {
			result, severity = logging.ResultSuccess, logging.SeverityInfo
		}
		level := slog.LevelWarn
		if outcome == "completed" {
			level = slog.LevelInfo
		}
		s.Log.Protocol("dns", "xfer-out", level, "DNS zone transfer "+outcome, slog.String("zone", zoneName), slog.String("peer", remoteIP), slog.String("outcome", outcome))
		var target *logging.AuditTarget
		if zoneName != "" {
			target = &logging.AuditTarget{Type: "zone", ID: zoneName}
		}
		s.Log.Audit(logging.AuditEntry{
			Event: "dns.zone_transfer", Category: logging.CategorySecurity,
			Severity: severity, Actor: actor, Target: target,
			Details: map[string]any{"outcome": outcome}, Result: result,
		})
		notifyZoneTransferAlert(s.adminNotifier, remoteIP, keyName, zoneName, outcome)
	})
	tsigsProvider := dns.NewDynamicTSIGProvider(func(keyName string) (dns.TSIGCredential, error) {
		if s.EncryptionKeys == nil {
			return dns.TSIGCredential{}, errors.New("startup: TSIG encryption keys are unavailable")
		}
		ctx, cancel := context.WithTimeout(context.Background(), database.TimeoutSimple)
		defer cancel()
		key, err := tsigs.TSIGKeyByName(ctx, keyName)
		if err != nil {
			return dns.TSIGCredential{}, err
		}
		secret, err := s.EncryptionKeys.DecryptString(key.SecretEncrypted)
		if err != nil {
			return dns.TSIGCredential{}, errors.New("startup: TSIG key material cannot be decrypted")
		}
		return dns.TSIGCredential{Algorithm: key.Algorithm, Secret: secret}, nil
	})
	fqdn := ""
	if s.URLVars != nil {
		fqdn = s.URLVars.StartupFQDN()
	}
	if fqdn == "" {
		fqdn = s.Config.Server.FQDN
	}
	var gssTSIG *dns.GSSTSIGService
	if fqdn != "" {
		servicePrincipal := types.NewPrincipalName(nametype.KRB_NT_SRV_HST, "DNS/"+fqdn)
		gssTSIG = dns.NewGSSTSIGService(func() (dns.GSSAcceptorContext, error) {
			return gssapi.NewAcceptor(gssapi.WithServicePrincipal(&servicePrincipal))
		})
		tsigsProvider.SetGSSTSIGService(gssTSIG)
		authoritative.SetTKEYHandler(gssTSIG.HandleTKEY)
	} else {
		s.Log.Warnf("GSS-TSIG is unavailable until the server FQDN is configured or detected")
	}
	authoritative.SetUpdateAuthFailureHandler(func(remoteIP, zoneName, reason string) {
		s.Log.Protocol("dns", "security", slog.LevelWarn, "DNS UPDATE authentication failed", slog.String("zone", zoneName), slog.String("peer", remoteIP), slog.String("reason", reason))
		var target *logging.AuditTarget
		if zoneName != "" {
			target = &logging.AuditTarget{Type: "zone", ID: zoneName}
		}
		s.Log.Audit(logging.AuditEntry{
			Event:    "dns.update_auth_failed",
			Category: logging.CategorySecurity,
			Severity: logging.SeverityWarn,
			Actor:    logging.AuditActor{Type: "anonymous", IP: remoteIP},
			Target:   target,
			Details:  map[string]any{"reason": reason},
			Result:   logging.ResultFailure,
		})
	})
	handleDNSUpdate := func(ctx context.Context, keyName, remoteIP string, message *mdns.Msg, wire []byte) *mdns.Msg {
		response := new(mdns.Msg)
		response.SetReply(message)
		response.Authoritative = true
		principal := ""
		var rcode int
		var err error
		if signature := message.IsTsig(); signature != nil && mdns.CanonicalName(signature.Algorithm) == "gss-tsig." && gssTSIG != nil {
			principal, _ = gssTSIG.PeerName(keyName)
			if principal == "" {
				rcode = mdns.RcodeNotAuth
			} else {
				rcode, err = userservice.ApplyGSSTSIGUpdate(ctx, tsigs, principal, message, time.Now().UTC(), s.forwardSecondaryUpdate)
			}
		} else if message != nil && message.IsTsig() == nil {
			if _, signed := dns.SIG0RequestSigner(message); signed {
				rcode, err = userservice.ApplySIG0Update(ctx, tsigs, keyName, message, wire, time.Now().UTC(), s.forwardSecondaryUpdate)
			} else {
				rcode, err = userservice.ApplyTSIGUpdate(ctx, tsigs, keyName, message, time.Now().UTC(), s.forwardSecondaryUpdate)
			}
		} else {
			rcode, err = userservice.ApplyTSIGUpdate(ctx, tsigs, keyName, message, time.Now().UTC(), s.forwardSecondaryUpdate)
		}
		if err != nil {
			rcode = mdns.RcodeServerFailure
		}
		zoneName := ""
		if message != nil && len(message.Question) > 0 {
			zoneName = mdns.CanonicalName(message.Question[0].Name)
		}
		level := slog.LevelInfo
		if err != nil || rcode != mdns.RcodeSuccess {
			level = slog.LevelWarn
		}
		s.Log.Protocol("dns", "update", level, "DNS UPDATE completed", slog.String("zone", zoneName), slog.Int("rcode", rcode))
		result, severity := logging.ResultSuccess, logging.SeverityInfo
		if err != nil || rcode != mdns.RcodeSuccess {
			result, severity = logging.ResultFailure, logging.SeverityWarn
		}
		actor := logging.AuditActor{Type: logging.ActorToken, ID: keyName, IP: remoteIP}
		if principal != "" {
			actor = logging.AuditActor{Type: "gss_tsig", ID: principal, IP: remoteIP}
		} else if message != nil && message.IsTsig() == nil {
			if _, signed := dns.SIG0RequestSigner(message); signed {
				actor = logging.AuditActor{Type: "sig0", ID: keyName, IP: remoteIP}
			}
		}
		s.Log.Audit(logging.AuditEntry{
			Event:    "dns.update_attempt",
			Category: logging.CategorySecurity,
			Severity: severity,
			Actor:    actor,
			Target:   &logging.AuditTarget{Type: "zone", ID: zoneName},
			Details:  map[string]any{"rcode": rcode},
			Result:   result,
		})
		if err != nil {
			response.Rcode = mdns.RcodeServerFailure
			return response
		}
		response.Rcode = rcode
		return response
	}
	authoritative.SetUpdateHandler(func(ctx context.Context, keyName, remoteIP string, message *mdns.Msg) *mdns.Msg {
		return handleDNSUpdate(ctx, keyName, remoteIP, message, nil)
	})
	authoritative.SetSIG0UpdateHandler(func(ctx context.Context, keyName, remoteIP string, message *mdns.Msg, wire []byte) *mdns.Msg {
		return handleDNSUpdate(ctx, keyName, remoteIP, message, wire)
	})
	var service *dns.Service
	if s.privilegedListeners.dnsUDP != nil || s.privilegedListeners.dnsTCP != nil {
		service, err = dns.StartDo53WithListeners(s.privilegedListeners.dnsUDP, s.privilegedListeners.dnsTCP, authoritative.Handler(), tsigsProvider)
	} else {
		service, err = dns.StartDo53(s.Config.DNSAddress(), s.Config.DNS.Port, authoritative.Handler(), tsigsProvider)
	}
	if err != nil {
		return err
	}
	s.privilegedListeners.dnsUDP = nil
	s.privilegedListeners.dnsTCP = nil
	s.DNS = service
	s.DNSRootHints = rootHints
	s.DNSResolver = iterativeResolver
	s.registerDNSForwarderHealthChecks(iterativeResolver)
	s.DNSQuery = authoritative
	address := net.JoinHostPort(s.Config.DNSAddress(), strconv.Itoa(s.Config.DNS.Port))
	s.Log.Infof("Do53 UDP and TCP listeners bound on %s", address)
	return nil
}

func notifyZoneTransferAlert(notifier any, remoteIP, keyName, zoneName, outcome string) {
	if outcome == "completed" {
		return
	}
	securityNotifier, ok := notifier.(interface {
		NotifySecurityAlert(context.Context, string, map[string]any)
	})
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	securityNotifier.NotifySecurityAlert(ctx, "dns.zone_transfer", map[string]any{
		"source_ip": remoteIP,
		"key_name":  keyName,
		"zone":      zoneName,
		"outcome":   outcome,
	})
}

// startDoT starts the encrypted DNS transport after HTTP has prepared the
// shared certificate manager and listener that may answer ACME challenges.
func (s *Server) startDoT() error {
	if !s.Config.DNS.Enabled || !s.Config.DNS.DoT.Enabled || s.DNSQuery == nil {
		if s.privilegedListeners.dot != nil {
			_ = s.privilegedListeners.dot.Close()
			s.privilegedListeners.dot = nil
		}
		return nil
	}
	if s.SSL == nil {
		s.Log.Warnf("DoT listener is disabled because no TLS certificate is available")
		if s.privilegedListeners.dot != nil {
			_ = s.privilegedListeners.dot.Close()
			s.privilegedListeners.dot = nil
		}
		return nil
	}
	var service *dns.DoTService
	var err error
	if s.privilegedListeners.dot != nil {
		service, err = dns.StartDoTWithListener(s.privilegedListeners.dot, s.DNSQuery.Handler(), s.SSL.TLSConfig())
	} else {
		service, err = dns.StartDoT(s.Config.DoTAddress(), s.Config.DNS.DoT.Port, s.DNSQuery.Handler(), s.SSL.TLSConfig())
	}
	if err != nil {
		return err
	}
	s.privilegedListeners.dot = nil
	s.DoT = service
	address := net.JoinHostPort(s.Config.DoTAddress(), strconv.Itoa(s.Config.DNS.DoT.Port))
	s.Log.Infof("DoT TLS listener bound on %s", address)
	return nil
}

// startDoQ starts the encrypted DNS-over-QUIC transport after the shared
// certificate manager is ready.
func (s *Server) startDoQ() error {
	if !s.Config.DNS.Enabled || !s.Config.DNS.DoQ.Enabled || s.DNSQuery == nil {
		if s.privilegedListeners.doq != nil {
			_ = s.privilegedListeners.doq.Close()
			s.privilegedListeners.doq = nil
		}
		return nil
	}
	if s.SSL == nil {
		s.Log.Warnf("DoQ listener is disabled because no TLS certificate is available")
		if s.privilegedListeners.doq != nil {
			_ = s.privilegedListeners.doq.Close()
			s.privilegedListeners.doq = nil
		}
		return nil
	}
	var service *dns.DoQService
	var err error
	if s.privilegedListeners.doq != nil {
		service, err = dns.StartDoQWithPacketConn(s.privilegedListeners.doq, s.DNSQuery.Handler(), s.SSL.TLSConfig())
	} else {
		service, err = dns.StartDoQ(s.Config.DoQAddress(), s.Config.DNS.DoQ.Port, s.DNSQuery.Handler(), s.SSL.TLSConfig())
	}
	if err != nil {
		return err
	}
	s.privilegedListeners.doq = nil
	s.DoQ = service
	address := net.JoinHostPort(s.Config.DoQAddress(), strconv.Itoa(s.Config.DNS.DoQ.Port))
	s.Log.Infof("DoQ QUIC listener bound on %s", address)
	return nil
}

func (s *Server) closeDNSPrebound() {
	for _, listener := range []interface{ Close() error }{
		s.privilegedListeners.dnsUDP,
		s.privilegedListeners.dnsTCP,
		s.privilegedListeners.dot,
		s.privilegedListeners.doq,
	} {
		if listener != nil {
			_ = listener.Close()
		}
	}
	s.privilegedListeners.dnsUDP = nil
	s.privilegedListeners.dnsTCP = nil
	s.privilegedListeners.dot = nil
	s.privilegedListeners.doq = nil
}

// stopDNS closes DNS transports before the database they serve closes.
func (s *Server) stopDNS() error {
	unregisterDNSForwarderHealthChecks()
	var errs []error
	if s.DoT != nil {
		if err := s.DoT.Shutdown(); err != nil {
			errs = append(errs, fmt.Errorf("stopping DoT listener: %w", err))
		}
		s.DoT = nil
	}
	if s.DoQ != nil {
		if err := s.DoQ.Shutdown(); err != nil {
			errs = append(errs, fmt.Errorf("stopping DoQ listener: %w", err))
		}
		s.DoQ = nil
	}
	if s.DNS != nil {
		if err := s.DNS.Shutdown(); err != nil {
			errs = append(errs, fmt.Errorf("stopping DNS listeners: %w", err))
		}
		s.DNS = nil
	}
	if err := s.stopDNSDnstap(); err != nil {
		errs = append(errs, fmt.Errorf("stopping DNS dnstap exporter: %w", err))
	}
	return errors.Join(errs...)
}
