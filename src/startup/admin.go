package startup

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/handler"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/template"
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
	svc.SetPasswordPolicy(s.Config.Server.Security.Password)
	svc.SetPartialSessionTTL(s.Config.Server.Auth.PartialSessionTTL.Duration())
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
	securityCipher, err := security.NewCipher(s.Config.Server.Security.EncryptionKey, s.Config.Server.Security.EncryptionKeyVersion)
	if err != nil && !s.Config.SecretsUnavailable() {
		return nil, err
	}
	svc.SetSecurityCipher(securityCipher)

	return admin.New(admin.Options{
		Service: svc,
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
		SecurityDB:           s.ServerDB,
		SecurityPGPMetadata:  securityPGPMetadata(s.ServerDB),
		SecurityPGPPublic:    func(context.Context) (string, error) { return security.ReadPGPPublic(s.Paths.Config) },
		GenerateSecurityPGP:  s.generateSecurityPGP,
		RotateSecurityPGP:    s.rotateSecurityPGP,
		RepublishSecurityPGP: s.publishSecurityKeyservers,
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
		ImportSecurityPGP:    s.importSecurityPGP,
		DeleteSecurityPGP:    s.deleteSecurityPGP,
		DecryptSecurityValue: securityCipher.DecryptString,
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
		Updates:     update.NewClient(),
		BinaryPath:  s.Paths.Binary,
		ServiceName: paths.ProjectName(),
		DataDir:     s.Paths.Data,
		Backups:     s.Backup,
		Config:      s.Config,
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
		SSLRoot:       s.Paths.SSL,
		LogRoot:       s.Paths.Logs,
		Templates:     pages,
		IsRegularUser: regularUserSession(users),
		ClientIP:      middleware.ClientIPFunc(s.URLVars),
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
