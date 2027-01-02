package startup

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	dnsservice "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/notify"
	"github.com/webappsgo/redxt/src/overlay"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/rotation"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/handler"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/service"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
	"github.com/webappsgo/redxt/src/update"
	"github.com/webappsgo/redxt/src/urlvars"
)

// openAdminService builds the AI.md PART 17 admin account lifecycle.
// Every project ships an admin panel, so unlike the Regular User
// subsystem it has no enabled flag: it is absent only when the
// databases it reads and writes are not open.
//
// It is built ahead of the Regular User handler, which needs it to
// answer an admin sign-in on the shared login form, and ahead of the
// admin panel handler itself, which needs it for the same reason the
// Regular User handler needs the Regular User service.
func (s *Server) openAdminService() *admin.Service {
	if s.UsersDB == nil || s.ServerDB == nil {
		return nil
	}
	svc := admin.NewService(s.UsersDB, s.ServerDB, s.Config.Server.Security.AccountLockout)
	s.registerAgentHealthChecks()
	svc.SetSetupTokenPath(filepath.Join(s.Paths.Config, security.SetupTokenFilename))
	svc.SetPasswordPolicy(s.Config.Server.Security.Password)
	svc.SetSessionPolicy(s.Config.Server.Session)
	svc.SetPartialSessionTTL(s.Config.Server.Auth.PartialSessionTTL.Duration())
	svc.SetEmailVerificationPolicy(func() bool {
		return s.Config.Server.Users.Registration.RequireEmailVerification
	}, func(context.Context) bool {
		_, available := s.Config.SMTPTransport()
		return available
	})
	svc.SetNotificationDelivery(s.Config.AdminBasePath(), s.Config.Server.Notifications.RetentionDays, s.Config.Server.Notifications.Email.Events, func(ctx context.Context, recipient, templateName string, values map[string]string) error {
		mailCfg := s.Config.Server.Notifications.Email
		_, available := s.Config.SMTPTransport()
		if !available {
			return nil
		}
		message, err := notify.Load(filepath.Dir(s.Config.Path()), templateName)
		if err != nil {
			return err
		}
		base := notify.Vars(notify.GlobalVarInput{
			AppName: s.Config.Server.ApplicationName, AppURL: s.Config.Server.PublicOrigin,
			FQDN: s.Config.Server.FQDN, AdminEmail: mailCfg.From.Email,
			RecipientEmail: recipient, Now: time.Now(),
		})
		rendered := notify.RenderTemplate(message, notify.Merge(base, values))
		return s.sendContactMail(ctx, recipient, rendered.Subject, rendered.Body, "")
	})
	svc.SetWebhookDelivery(s.queueWebhookEvent)
	svc.SetSecurityEvent(func(event string, details map[string]any) {
		attrs := make([]slog.Attr, 0, len(details))
		for key, value := range details {
			attrs = append(attrs, slog.Any(key, value))
		}
		s.Log.Security(event, attrs...)
	})
	return svc
}

// openAdminHandler builds the admin panel's server-rendered surface.
func (s *Server) openAdminHandler(svc *admin.Service, users *handler.Handler) (*admin.Handler, error) {
	if svc == nil {
		return nil, nil
	}

	pages, err := template.New()
	if err != nil {
		return nil, err
	}
	keys := s.EncryptionKeys
	if keys == nil {
		securityCipher, err := security.NewCipher(s.Config.Server.Security.EncryptionKey, s.Config.Server.Security.EncryptionKeyVersion)
		if err != nil && !s.Config.SecretsUnavailable() {
			return nil, err
		}
		keys = security.NewKeyRing(securityCipher)
	}
	svc.SetSecurityKeyRing(keys)

	return admin.New(admin.Options{
		CacheDir: s.Paths.Cache,
		Service:  svc,
		RegularUsers: func() *service.Service {
			if users == nil {
				return nil
			}
			return users.Service()
		}(),
		URLVars:          s.URLVars,
		OverlayAddresses: s.overlayAddresses,
		TorManager: func() *overlay.TorManager {
			tor, _, _, _ := s.overlaySnapshot()
			return tor
		},
		TorConfigChanged: s.applyTorConfig,
		I2PManager: func() *overlay.I2PManager {
			_, i2p, _, _ := s.overlaySnapshot()
			return i2p
		},
		I2PConfigChanged: s.applyI2PConfig,
		I2PRegenerate:    s.regenerateI2P,
		ResolveOrigin: func(req *http.Request) (string, string) {
			proto, host, port := s.URLVars.URLVars(req)
			if host == "" {
				return "", ""
			}
			origin := string(proto) + "://" + host
			if port != "" {
				origin += ":" + port
			}
			return string(proto), origin
		},
		SecurityDB: s.ServerDB,
		TFTPPolicyChanged: func(policy tftpservice.SourcePolicy) {
			if s.TFTP != nil {
				if err := s.refreshTFTPPolicyWithBase(context.Background(), policy); err != nil && s.Log != nil {
					s.Log.Warnf("Refresh agent-derived TFTP sources: %v", err)
				}
			}
		},
		DNSRecursionPolicyChanged: s.applyDNSRecursionPolicy,
		DNSDnstapSettingsChanged:  s.applyDNSDnstapSettings,
		DNSConditionalForwardRulesChanged: func(rules []dnsservice.ConditionalForwardRule) {
			if s.DNSResolver == nil {
				return
			}
			if err := s.DNSResolver.SetConditionalForwardRules(rules); err != nil && s.Log != nil {
				s.Log.Errorf("Apply conditional DNS forward rules: %v", err)
			}
		},
		DNSClientGroupForwardRulesChanged: func(rules []dnsservice.ClientGroupForwardRule) {
			if s.DNSResolver == nil {
				return
			}
			if err := s.DNSResolver.SetClientGroupForwardRules(rules); err != nil && s.Log != nil {
				s.Log.Errorf("Apply DNS client-group forward rules: %v", err)
			}
		},
		RotateInstallationSecret: func(ctx context.Context, actor, ip, reason string) error {
			service := rotation.Service{Config: s.Config, ServerDB: s.ServerDB, UsersDB: s.UsersDB, Audit: func(event string, details map[string]any) {
				s.Log.Audit(logging.AuditEntry{Event: event, Category: logging.CategorySecurity, Severity: logging.SeverityInfo, Actor: logging.AuditActor{Type: logging.ActorAdmin, ID: actor}, Details: details, Result: logging.ResultSuccess})
			}}
			_, err := service.RotateInstallationSecret(ctx, rotation.Request{Reason: reason, Actor: actor, IP: ip})
			return err
		},
		RotateAgentSigningKey: func(ctx context.Context, actor string) (string, string, int, error) {
			return s.rotateAgentSigningKey(ctx, actor)
		},
		RevokeAgentSigningKey: func(ctx context.Context, actor, kid string) (int, error) {
			return s.revokeAgentSigningKey(ctx, actor, kid)
		},
		RotateEncryptionKey: func(ctx context.Context, actor, ip, reason string) error {
			service := rotation.Service{Config: s.Config, ServerDB: s.ServerDB, UsersDB: s.UsersDB, Audit: func(event string, details map[string]any) {
				s.Log.Audit(logging.AuditEntry{Event: event, Category: logging.CategorySecurity, Severity: logging.SeverityInfo, Actor: logging.AuditActor{Type: logging.ActorAdmin, ID: actor}, Details: details, Result: logging.ResultSuccess})
			}}
			var oldCipher *security.Cipher
			oldVersion := s.Config.Server.Security.EncryptionKeyVersion
			if s.EncryptionKeys != nil {
				oldCipher = s.EncryptionKeys.Current()
			}
			_, rotateErr := service.RotateEncryptionKey(ctx, rotation.Request{Reason: reason, Actor: actor, IP: ip})
			if s.Config.Server.Security.EncryptionKeyVersion != oldVersion {
				newCipher, cipherErr := security.NewCipher(s.Config.Server.Security.EncryptionKey, s.Config.Server.Security.EncryptionKeyVersion)
				if cipherErr != nil {
					return cipherErr
				}
				replacement := security.NewKeyRing(newCipher)
				if oldCipher != nil {
					replacement = security.NewKeyRing(newCipher, oldCipher)
				}
				if s.EncryptionKeys == nil {
					s.EncryptionKeys = replacement
				} else {
					s.EncryptionKeys.ReplaceWith(replacement)
				}
				svc.SetSecurityKeyRing(s.EncryptionKeys)
			}
			if rotateErr != nil {
				return rotateErr
			}
			updated, _, recoverErr := service.RecoverEncryptionKeyRotation(ctx)
			if recoverErr != nil {
				return recoverErr
			}
			if s.EncryptionKeys == nil {
				s.EncryptionKeys = updated
			} else {
				s.EncryptionKeys.ReplaceWith(updated)
			}
			svc.SetSecurityKeyRing(s.EncryptionKeys)
			return nil
		},
		Allowlist: s.allowlistLookup,
		IPBlocks:  s.ipBlockLookup,
		ServerStatus: func(ctx context.Context) template.AdminServerStatus {
			doc := redxtserver.BuildHealthResponse(redxtserver.Options{Config: s.Config, Mode: s.Mode.GetAppModeString(), Started: s.Started}, s.healthProbe(ctx))
			return adminServerStatus(doc.Status)
		},
		BuildClusterBootstrap: s.buildClusterBootstrap,
		ClusterInstanceID:     s.clusterInstanceID,
		SecurityPGPMetadata:   securityPGPMetadata(s.ServerDB),
		SecurityPGPPublic:     func(context.Context) (string, error) { return security.ReadPGPPublic(s.Paths.Config) },
		GenerateSecurityPGP:   s.generateSecurityPGP,
		RotateSecurityPGP:     s.rotateSecurityPGP,
		RepublishSecurityPGP:  s.publishSecurityKeyservers,
		ExportSecurityPGP: func(ctx context.Context) (string, error) {
			secretValue, secretVersion, _, err := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation)
			if err != nil {
				return "", err
			}
			installationSecret, err := security.DecodeSecret(security.SecretInstallation, secretValue, secretVersion)
			if err != nil {
				return "", err
			}
			privateEncrypted, err := security.ReadPGPPrivateEncrypted(s.Paths.Config)
			if err != nil {
				return "", err
			}
			return security.DecryptPGPPrivateKey(privateEncrypted, installationSecret)
		},
		ImportSecurityPGP: s.importSecurityPGP,
		DeleteSecurityPGP: s.deleteSecurityPGP,
		DecryptSecurityValue: func(value string) (string, error) {
			if s.EncryptionKeys == nil {
				return "", security.ErrDecryptFailed
			}
			return s.EncryptionKeys.DecryptString(value)
		},
		DecryptSecurityReport: func(ctx context.Context, encrypted string) (string, error) {
			secretValue, secretVersion, _, err := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation)
			if err != nil {
				return "", err
			}
			installationSecret, err := security.DecodeSecret(security.SecretInstallation, secretValue, secretVersion)
			if err != nil {
				return "", err
			}
			privateEncrypted, err := security.ReadPGPPrivateEncrypted(s.Paths.Config)
			if err != nil {
				return "", err
			}
			privateKey, err := security.DecryptPGPPrivateKey(privateEncrypted, installationSecret)
			if err != nil {
				return "", err
			}
			return security.DecryptPGP(privateKey, encrypted)
		},
		SecurityNotify: func(ctx context.Context, contact, status, comment, disclosureDate string) error {
			var researcher struct {
				Email string `json:"email"`
				GPG   string `json:"researcher_gpg"`
			}
			if err := json.Unmarshal([]byte(contact), &researcher); err != nil {
				return err
			}
			if researcher.Email == "" {
				return nil
			}
			body := "The status of your security report changed to: " + status + "\n"
			if comment != "" {
				body += "Maintainer comment: " + comment + "\n"
			}
			if disclosureDate != "" {
				body += "Expected disclosure date: " + disclosureDate + "\n"
			}
			if strings.TrimSpace(researcher.GPG) != "" {
				publicKey, err := security.ResolveResearcherPublicKey(ctx, researcher.GPG)
				if err != nil {
					return err
				}
				body, err = security.EncryptPGP(publicKey, body)
				if err != nil {
					return err
				}
			}
			return s.sendContactMail(ctx, researcher.Email, "Security report status updated", body, "")
		},
		SecurityEvent: func(event string, details map[string]any) {
			attrs := make([]slog.Attr, 0, len(details))
			for key, value := range details {
				attrs = append(attrs, slog.Any(key, value))
			}
			s.Log.Security(event, attrs...)
		},
		Updates:         update.NewClient(),
		BinaryPath:      s.Paths.Binary,
		ServiceName:     paths.ProjectName(),
		DataDir:         s.Paths.Data,
		StartedElevated: paths.StartedElevated(),
		RequestRestart: func() bool {
			if s.restartRequested == nil || !serviceRestartsOnFailure(serviceManagerDetector()) {
				return false
			}
			select {
			case s.restartRequested <- struct{}{}:
				return true
			default:
				return false
			}
		},
		Backups: s.Backup,
		Config:  s.Config,
		GeoIPDatabases: func() []admin.GeoIPDatabaseState {
			if s.GeoIP == nil {
				return nil
			}
			states := s.GeoIP.Databases()
			result := make([]admin.GeoIPDatabaseState, 0, len(states))
			for _, state := range states {
				result = append(result, admin.GeoIPDatabaseState{
					ID: state.ID, File: state.File, DatabaseType: state.DatabaseType,
					BuildEpoch: state.BuildEpoch, Size: state.Size, LastUpdated: state.LastUpdated,
				})
			}
			return result
		},
		GeoIPPolicyChanged: func(policy config.GeoIP) {
			if s.GeoIP != nil {
				s.GeoIP.SetPolicy(policy)
			}
		},
		Blocklists: s.Blocklists,
		ReloadBlocklists: func() {
			s.reloadBlocklistConfiguration()
		},
		RetireBlocklistSource: func(id string) error {
			if s.Blocklists == nil {
				return nil
			}
			return s.Blocklists.RetireSource(id)
		},
		SSLRoot:         s.Paths.SSL,
		LogRoot:         s.Paths.Logs,
		Templates:       pages,
		IsRegularUser:   regularUserSession(users),
		ClientIP:        middleware.ClientIPFunc(s.URLVars),
		TransferLimiter: s.transferLimiter,
		AfterRestore: func(action func() error) bool {
			if s.restoreRequested == nil {
				return false
			}
			select {
			case s.restoreRequested <- action:
				return true
			default:
				return false
			}
		},
		Started:   s.Started,
		Scheduler: func() *scheduler.Scheduler { return s.scheduler },
		Audit: func(event, actor string, details map[string]any, success bool) {
			result := logging.ResultFailure
			severity := logging.SeverityWarn
			if success {
				result = logging.ResultSuccess
			}
			if success {
				severity = logging.SeverityInfo
			}
			s.Log.Audit(logging.AuditEntry{
				Event: event, Category: logging.CategoryServer, Severity: severity,
				Actor:   logging.AuditActor{Type: logging.ActorAdmin, ID: actor},
				Details: details, Result: result,
			})
		},
		AuditContext: func(ctx context.Context, event, actor string, details map[string]any, success bool) {
			result := logging.ResultFailure
			severity := logging.SeverityWarn
			if success {
				result = logging.ResultSuccess
				severity = logging.SeverityInfo
			}
			s.Log.Audit(logging.AuditEntry{
				Event: event, Category: logging.CategoryServer, Severity: severity,
				Actor:   logging.AuditActor{Type: logging.ActorAdmin, ID: actor},
				Details: details, Result: result, Source: auditSource(ctx),
			})
		},
		LogSettingsChanged: s.reconfigureLoggerFromCurrentConfig,
		FQDN: func() string {
			if s.SSL == nil {
				return ""
			}
			return s.SSL.FQDN()
		},
		IsHTTPS: func(req *http.Request) bool {
			proto, _, _ := s.URLVars.URLVars(req)
			return proto == urlvars.ProtoHTTPS
		},
	})
}

func (s *Server) applyDNSRecursionPolicy(policy config.DNSRecursion) {
	if s.DNSQuery != nil {
		s.DNSQuery.SetRecursionACL(s.makeDNSRecursionACL(policy))
	}
	if s.DNSResolver == nil {
		return
	}
	anchors, err := configuredDNSNegativeTrustAnchors(policy.NegativeTrustAnchors)
	if err != nil {
		if s.Log != nil {
			s.Log.Warnf("Apply DNSSEC negative trust anchors: invalid configuration: %v", err)
		}
		return
	}
	changed, err := s.DNSResolver.SetNegativeTrustAnchors(anchors)
	if err != nil {
		if s.Log != nil {
			s.Log.Warnf("Apply DNSSEC negative trust anchors: %v", err)
		}
		return
	}
	s.DNSQuery.InvalidateRecursiveCacheZones(changed)
}

func (s *Server) makeDNSRecursionACL(policy config.DNSRecursion) *dnsservice.RecursionACL {
	cidrs := policy.AllowedCIDRs
	if policy.AllowAny {
		cidrs = []string{"any"}
	}
	acl, err := dnsservice.NewRecursionACL(cidrs)
	if err != nil {
		if s.Log != nil {
			s.Log.Warnf("Invalid DNS recursion ACL; keeping private-network defaults: %v", err)
		}
		acl, _ = dnsservice.NewRecursionACL(nil)
	}
	return acl
}

func adminServerStatus(status string) template.AdminServerStatus {
	switch status {
	case health.StatusHealthy:
		return template.AdminServerStatus{Healthy: true, StatusText: "Healthy"}
	case health.StatusDegraded:
		return template.AdminServerStatus{Degraded: true, StatusText: "Degraded"}
	case health.StatusRestartRequired:
		return template.AdminServerStatus{Degraded: true, StatusText: "Restart Required"}
	default:
		return template.AdminServerStatus{StatusText: "Issues"}
	}
}

// regularUserSession reports whether a request carries a valid,
// signed-in Regular User session, without re-verifying the credential:
// it reads the identity the Regular User service already resolves for
// its own session cookie. A disabled Regular User subsystem never
// reports one, so the admin dashboard falls through to the shared
// sign-in page instead.
func regularUserSession(users *handler.Handler) func(*http.Request) bool {
	if users == nil {
		return nil
	}
	return func(r *http.Request) bool {
		cookie, err := r.Cookie(users.SessionCookieName())
		if err != nil || cookie.Value == "" {
			return false
		}
		_, _, err = users.Service().ResolveSession(r.Context(), cookie.Value)
		return err == nil
	}
}
