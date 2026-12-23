package startup

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/notify"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/handler"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/urlvars"
)

// openUsers builds the Regular User subsystem from AI.md PART 34
// (Multi-User), PART 35 (Organizations), and PART 36 (Custom Domains).
//
// It returns nil when the subsystem is switched off, and the caller then
// mounts none of its routes and installs none of its credential
// verification: a disabled subsystem is absent from the running server
// rather than present and refusing.
//
// adminSvc backs the admin sign-in check the shared /server/auth/login
// form also performs (PART 17); a nil value simply leaves that fallback
// disabled.
func (s *Server) openUsers(adminSvc *admin.Service) (*handler.Handler, error) {
	if !s.Config.Server.Users.Enabled || s.UsersDB == nil {
		return nil, nil
	}

	cipher, err := security.NewCipher(
		s.Config.Server.Security.EncryptionKey,
		s.Config.Server.Security.EncryptionKeyVersion,
	)
	if err != nil && !s.Config.SecretsUnavailable() {
		return nil, err
	}
	keys := s.EncryptionKeys
	if keys == nil {
		keys = security.NewKeyRing(cipher)
	}

	svc, err := service.New(service.Options{
		Store:        store.New(s.UsersDB),
		ServerDB:     s.ServerDB,
		Config:       s.Config,
		Cipher:       cipher,
		KeyRing:      keys,
		DataDir:      s.Paths.Data,
		PrivacyAudit: s.recordPrivacyAudit,
		WebhookEvent: func(ctx context.Context, event string, details map[string]any) error {
			name, _ := details["name"].(string)
			subject := "DNS configuration changed"
			if name != "" {
				subject += ": " + name
			}
			return s.queueWebhookEvent(ctx, notify.WebhookEvent{
				Role: "admin", Event: event, Subject: subject,
				Body: "A DNS zone or record configuration changed. Review the audit log in the administration panel.",
				Severity: "info", Timestamp: time.Now().UTC(),
			})
		},
		SecurityEvent: func(_ context.Context, event string, details map[string]any) error {
			attrs := make([]slog.Attr, 0, len(details))
			for key, value := range details {
				attrs = append(attrs, slog.Any(key, value))
			}
			s.Log.Security(event, attrs...)
			return nil
		},
		UserNotificationEmail: func(ctx context.Context, recipient, templateName string, values map[string]string) error {
			mailCfg := s.Config.Server.Notifications.Email
			_, smtpAvailable := s.Config.SMTPTransport()
			if !smtpAvailable {
				return nil
			}
			message, loadErr := notify.Load(filepath.Dir(s.Config.Path()), templateName)
			if loadErr != nil {
				return loadErr
			}
			base := notify.Vars(notify.GlobalVarInput{
				AppName: s.Config.Server.ApplicationName, AppURL: s.Config.Server.PublicOrigin,
				FQDN: s.Config.Server.FQDN, AdminEmail: mailCfg.From.Email,
				RecipientEmail: recipient, Now: time.Now(),
			})
			rendered := notify.RenderTemplate(message, notify.Merge(base, values))
			return s.sendContactMail(ctx, recipient, rendered.Subject, rendered.Body, "")
		},
	})
	if err != nil {
		return nil, err
	}

	// Custom-domain certificates are issued by the same manager that
	// holds the server's own certificate, which is what keeps PART 36
	// from growing a second TLS path beside PART 15.
	svc.SetCertManager(s.SSL)
	if err := svc.LoadDomainCertificates(context.Background()); err != nil {
		return nil, err
	}

	pages, err := template.New()
	if err != nil {
		return nil, err
	}

	return handler.New(handler.Options{
		CacheDir:     s.Paths.Cache,
		DataDir:      s.Paths.Data,
		CVE:          s.CVE,
		Service:      svc,
		Config:       s.Config,
		Templates:    pages,
		URLVars:      s.URLVars,
		ClientIP:     middleware.ClientIPFunc(s.URLVars),
		AdminService: adminSvc,
		IsHTTPS: func(req *http.Request) bool {
			proto, _, _ := s.URLVars.URLVars(req)
			return proto == urlvars.ProtoHTTPS
		},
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
		SecurityID:     securityIDProvider(s.ServerDB),
		SecurityPGP:    securityPGPProvider(s.Paths.Config, s.ServerDB),
		SecurityThanks: securityThanksProvider(s.ServerDB),
		SecuritySubmit: s.securitySubmit,
		SecurityStatus: securityStatusProvider(s.ServerDB),
		ContactMAC:     contactMACProvider(s.ServerDB),
		CaptchaIssue:   captchaIssueProvider(s.ServerDB),
		CaptchaVerify:  captchaVerifyProvider(s.ServerDB),
		ContactDeliver: s.contactDeliver,
		SecurityIDInvalid: func(ctx context.Context, ip, userAgent, prefix string) error {
			s.Log.Security("security.security_id_invalid", slog.String("ip", ip), slog.String("user_agent", userAgent), slog.String("security_id_hash", prefix))
			return nil
		},
		SecurityEvent: func(_ context.Context, event string, details map[string]any) error {
			attrs := make([]slog.Attr, 0, len(details))
			for key, value := range details {
				attrs = append(attrs, slog.Any(key, value))
			}
			s.Log.Security(event, attrs...)
			return nil
		},
		PrivacyAudit: func(ctx context.Context, record handler.PrivacyAuditRecord) error {
			details, err := json.Marshal(record.Details)
			if err != nil {
				return err
			}
			_, err = database.ExecContext(ctx, s.ServerDB,
				database.TimeoutWrite,
				`INSERT INTO audit_log (event, actor_type, actor_id, ip_address, details, created_at)
				 VALUES (?, ?, ?, ?, ?, ?)`,
				record.Event, record.ActorType, record.ActorID, record.IPAddress, string(details), time.Now(),
			)
			return err
		},
	})
}

func securityIDProvider(db *database.DB) func(context.Context, string, time.Time) (string, int64, bool, error) {
	return func(ctx context.Context, supplied string, at time.Time) (string, int64, bool, error) {
		currentValue, currentVersion, _, err := database.GetSecret(ctx, db, security.SecretInstallation)
		if err != nil {
			return "", 0, false, err
		}
		current, err := security.DecodeSecret(security.SecretInstallation, currentValue, currentVersion)
		if err != nil {
			return "", 0, false, err
		}
		currentID, currentWindow := security.SecurityID(current.Value, at)
		if supplied == "" {
			return currentID, currentWindow, true, nil
		}
		window, valid := security.VerifySecurityID(current.Value, supplied, at)
		if valid {
			return currentID, window, true, nil
		}
		var previousValue string
		var previousVersion int
		var previousExpiry any
		err = database.QueryRowContext(ctx, db, database.TimeoutSimple, func(row *sql.Row) error {
			return row.Scan(&previousValue, &previousVersion, &previousExpiry)
		}, `SELECT value, version, expires_at FROM app_secrets WHERE name = ? AND version < ? ORDER BY version DESC LIMIT 1`, security.SecretInstallation, currentVersion)
		if err != nil {
			if database.IsNotFound(err) {
				return currentID, 0, false, nil
			}
			return "", 0, false, err
		}
		expires := database.ScanTime(previousExpiry)
		if expires.IsZero() || !at.Before(expires) {
			return currentID, 0, false, nil
		}
		previous, err := security.DecodeSecret(security.SecretInstallation, previousValue, previousVersion)
		if err != nil {
			return "", 0, false, err
		}
		window, valid = security.VerifySecurityID(previous.Value, supplied, at)
		return currentID, window, valid, nil
	}
}

func securityThanksProvider(db *database.DB) func(context.Context) ([]handler.SecurityThanksEntry, error) {
	return func(ctx context.Context) ([]handler.SecurityThanksEntry, error) {
		rows, cancel, err := database.QueryContext(ctx, db, database.TimeoutSimple,
			`SELECT COALESCE(v.credit_override, t.credit), t.disclosed_on, t.severity FROM security_thanks t LEFT JOIN security_thanks_visibility v ON v.tracking_id = t.tracking_id WHERE COALESCE(v.visible, 1) = 1 ORDER BY COALESCE(v.sort_order, 0), t.disclosed_on DESC, t.tracking_id`)
		if err != nil {
			return nil, err
		}
		defer cancel()
		defer func() { _ = rows.Close() }()
		entries := make([]handler.SecurityThanksEntry, 0)
		for rows.Next() {
			var entry handler.SecurityThanksEntry
			var date any
			if err := rows.Scan(&entry.Credit, &date, &entry.Severity); err != nil {
				return nil, err
			}
			entry.Date = database.ScanTime(date)
			entries = append(entries, entry)
		}
		return entries, rows.Err()
	}
}

func contactMACProvider(db *database.DB) func(context.Context, string, string) (string, bool, error) {
	return func(ctx context.Context, message, supplied string) (string, bool, error) {
		value, version, _, err := database.GetSecret(ctx, db, security.SecretInstallation)
		if err != nil {
			return "", false, err
		}
		current, err := security.DecodeSecret(security.SecretInstallation, value, version)
		if err != nil {
			return "", false, err
		}
		if supplied == "" {
			return current.Sign(message), true, nil
		}
		if current.Verify(message, supplied) {
			return "", true, nil
		}
		var previousValue string
		var previousVersion int
		var previousExpiry any
		err = database.QueryRowContext(ctx, db, database.TimeoutSimple, func(row *sql.Row) error {
			return row.Scan(&previousValue, &previousVersion, &previousExpiry)
		}, `SELECT value, version, expires_at FROM app_secrets WHERE name = ? AND version < ? ORDER BY version DESC LIMIT 1`, security.SecretInstallation, version)
		if err != nil {
			if database.IsNotFound(err) {
				return "", false, nil
			}
			return "", false, err
		}
		expires := database.ScanTime(previousExpiry)
		if expires.IsZero() || !time.Now().Before(expires) {
			return "", false, nil
		}
		previous, err := security.DecodeSecret(security.SecretInstallation, previousValue, previousVersion)
		if err != nil {
			return "", false, err
		}
		return "", previous.Verify(message, supplied), nil
	}
}

func captchaIssueProvider(db *database.DB) func(context.Context) (string, string, error) {
	return func(ctx context.Context) (string, string, error) {
		left, err := rand.Int(rand.Reader, big.NewInt(20))
		if err != nil {
			return "", "", err
		}
		right, err := rand.Int(rand.Reader, big.NewInt(20))
		if err != nil {
			return "", "", err
		}
		a, b := int(left.Int64())+1, int(right.Int64())+1
		sign := "+"
		answer := a + b
		if left.Int64()%2 == 1 {
			sign = "−"
			if b > a {
				a, b = b, a
			}
			answer = a - b
		}
		var idBytes [16]byte
		if _, err := rand.Read(idBytes[:]); err != nil {
			return "", "", err
		}
		id := hex.EncodeToString(idBytes[:])
		expires := time.Now().UTC().Add(10 * time.Minute)
		if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
			`INSERT INTO captcha_challenges (id, answer_hash, expires_at) VALUES (?, ?, ?)`, id, security.HashToken(strconv.Itoa(answer)), database.FormatTime(expires)); err != nil {
			return "", "", err
		}
		return id, fmt.Sprintf("%d %s %d = ?", a, sign, b), nil
	}
}

func captchaVerifyProvider(db *database.DB) func(context.Context, string, string) (bool, error) {
	return func(ctx context.Context, id, answer string) (bool, error) {
		verified := false
		err := database.WithTransaction(ctx, db, func(tx *sql.Tx) error {
			var stored string
			var expiresRaw any
			err := tx.QueryRowContext(ctx, `SELECT answer_hash, expires_at FROM captcha_challenges WHERE id = ?`, id).Scan(&stored, &expiresRaw)
			if err != nil {
				if database.IsNotFound(err) {
					return nil
				}
				return err
			}
			expires := database.ScanTime(expiresRaw)
			verified = expires.After(time.Now()) && security.VerifyTokenHash(strings.TrimSpace(answer), stored)
			_, err = tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE id = ?`, id)
			return err
		})
		return verified, err
	}
}

func securityStatusProvider(db *database.DB) func(context.Context, string, string, bool) (handler.SecurityStatus, error) {
	return func(ctx context.Context, trackingID, token string, consume bool) (handler.SecurityStatus, error) {
		var result handler.SecurityStatus
		err := database.WithTransaction(ctx, db, func(tx *sql.Tx) error {
			var tokenHash string
			var lastUsedRaw, closedRaw, disclosureRaw any
			if err := tx.QueryRowContext(ctx, `SELECT status, researcher_comment, disclosure_date, token_hash, token_last_used, closed_at FROM security_reports WHERE tracking_id = ?`, trackingID).
				Scan(&result.Status, &result.Comment, &disclosureRaw, &tokenHash, &lastUsedRaw, &closedRaw); err != nil {
				return err
			}
			if !security.VerifyTokenHash(token, tokenHash) {
				return database.ErrSecretNotFound
			}
			now := time.Now().UTC()
			if closed := database.ScanTime(closedRaw); !closed.IsZero() && now.After(closed.Add(30*24*time.Hour)) {
				return database.ErrSecretNotFound
			}
			if last := database.ScanTime(lastUsedRaw); !last.IsZero() && last.UTC().Format("2006-01-02") == now.Format("2006-01-02") {
				return database.ErrSecretNotFound
			}
			if consume {
				_, err := tx.ExecContext(ctx, `UPDATE security_reports SET token_last_used = ? WHERE tracking_id = ?`, now.Format("2006-01-02"), trackingID)
				if err != nil {
					return err
				}
			}
			if date := database.ScanTime(disclosureRaw); !date.IsZero() {
				result.DisclosureDate = date.UTC().Format("2006-01-02")
			}
			return nil
		})
		return result, err
	}
}

func (s *Server) securitySubmit(ctx context.Context, report handler.SecurityReportInput) (string, bool, bool, error) {
	s.securityMu.Lock()
	defer s.securityMu.Unlock()
	cipher, err := security.NewCipher(s.Config.Server.Security.EncryptionKey, s.Config.Server.Security.EncryptionKeyVersion)
	if err != nil {
		return "", false, false, err
	}
	bodyEnc, bodyAlgorithm := "", "aes-256-gcm"
	if publicKey, readErr := security.ReadPGPPublic(s.Paths.Config); readErr == nil {
		bodyEnc, err = security.EncryptPGP(publicKey, report.Body)
		bodyAlgorithm = "pgp"
	} else if !os.IsNotExist(readErr) {
		return "", false, false, readErr
	} else {
		bodyEnc, err = cipher.EncryptString(report.Body)
	}
	if err != nil {
		return "", false, false, err
	}
	contactEnc, err := cipher.EncryptString(report.Contact)
	if err != nil {
		return "", false, false, err
	}
	adminBodyEncrypted, err := cipher.EncryptString(report.Body)
	if err != nil {
		return "", false, false, err
	}
	creditPref := report.CreditPreference
	if creditPref == "anonymous" {
		creditPref = "anon"
	}
	var creditName any
	if report.CreditName != "" {
		creditName = report.CreditName
	}
	if _, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`INSERT INTO security_reports (tracking_id, id_window, severity, component, status, body_enc, body_alg, contact_enc, credit_pref, credit_name, cve_requested, token_hash, created_at, updated_at) VALUES (?, ?, ?, ?, 'received', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		report.TrackingID, report.IDWindow, report.Severity, report.Component, bodyEnc, bodyAlgorithm, contactEnc, creditPref, creditName, report.CVERequested, report.TokenHash, database.FormatTime(time.Now().UTC()), database.FormatTime(time.Now().UTC())); err != nil {
		return "", false, false, err
	}
	webhookSeverity := "info"
	switch strings.ToLower(report.Severity) {
	case "critical", "high":
		webhookSeverity = "critical"
	case "medium":
		webhookSeverity = "warning"
	}
	notified := s.queueWebhookEvent(ctx, notify.WebhookEvent{
		Role: "security", Event: "security.report_received", Subject: "Security report received",
		Body:     "A security report was received. Review Security -> Reports in the admin panel or export it with redxt --maintenance security export " + report.TrackingID + " --output FILE.",
		Severity: webhookSeverity, Tracking: report.TrackingID, Timestamp: time.Now().UTC(),
	}) == nil && s.hasWebhookForRole("security")
	type adminSecurityRecipient struct{ Email, PublicKey string }
	adminRecipients := make([]adminSecurityRecipient, 0)
	recipientsLoaded := s.UsersDB != nil
	if s.UsersDB != nil {
		rows, cancel, queryErr := database.QueryContext(ctx, s.UsersDB, database.TimeoutSimple, `SELECT email, pgp_public_key FROM admins WHERE disabled = 0 ORDER BY id`)
		if queryErr != nil {
			recipientsLoaded = false
		} else {
			for rows.Next() {
				var recipient adminSecurityRecipient
				if err := rows.Scan(&recipient.Email, &recipient.PublicKey); err != nil {
					recipientsLoaded = false
					break
				}
				recipient.Email = strings.TrimSpace(recipient.Email)
				recipient.PublicKey = strings.TrimSpace(recipient.PublicKey)
				if recipient.Email != "" {
					adminRecipients = append(adminRecipients, recipient)
				}
			}
			if rows.Err() != nil {
				recipientsLoaded = false
			}
			if closeErr := rows.Close(); closeErr != nil {
				recipientsLoaded = false
			}
			cancel()
		}
		if !recipientsLoaded {
			adminRecipients = nil
			s.Log.Security("security.report_notification_recipient_lookup_failed", slog.String("tracking_id", report.TrackingID))
		}
	}
	if recipientsLoaded && len(adminRecipients) == 0 && strings.TrimSpace(report.SecurityRecipient) != "" {
		adminRecipients = append(adminRecipients, adminSecurityRecipient{Email: strings.TrimSpace(report.SecurityRecipient)})
	}
	hasPersonalKey := false
	for _, recipient := range adminRecipients {
		if recipient.PublicKey == "" {
			continue
		}
		hasPersonalKey = true
		if encrypted, encryptErr := security.EncryptPGP(recipient.PublicKey, report.Body); encryptErr == nil {
			if err := s.sendContactMail(ctx, recipient.Email, "Security report received", encrypted, ""); err == nil {
				notified = true
			}
		}
	}
	if !hasPersonalKey {
		adminNotice := "AES-256-GCM encrypted report body (server.security.encryption_key):\n" + adminBodyEncrypted + "\n\nNo administrator personal OpenPGP key is configured; this notice uses the encrypted fallback."
		for _, recipient := range adminRecipients {
			if err := s.sendContactMail(ctx, recipient.Email, "Security report received", adminNotice, ""); err == nil {
				notified = true
			}
		}
	}
	var researcher struct {
		Email string `json:"email"`
	}
	ackSent := false
	if json.Unmarshal([]byte(report.Contact), &researcher) == nil && researcher.Email != "" && report.StatusURL != "" {
		body := "We received your security report. Tracking ID: " + report.TrackingID + "\nStatus: " + report.StatusURL
		var contactDetails struct {
			Email string `json:"email"`
			GPG   string `json:"researcher_gpg"`
		}
		if json.Unmarshal([]byte(report.Contact), &contactDetails) == nil {
			if strings.TrimSpace(contactDetails.GPG) != "" {
				if researcherKey, keyErr := security.ResolveResearcherPublicKey(ctx, contactDetails.GPG); keyErr == nil {
					if encrypted, encryptErr := security.EncryptPGP(researcherKey, body); encryptErr == nil {
						body = encrypted
					} else {
						body = ""
					}
				} else {
					body = ""
				}
			}
			if body != "" && s.sendContactMail(ctx, contactDetails.Email, "Security report received", body, "") == nil {
				ackSent = true
			}
		}
	}
	return report.TrackingID, notified, ackSent, nil
}

func (s *Server) contactDeliver(ctx context.Context, kind, recipient, subject, body, replyTo string) error {
	if strings.TrimSpace(recipient) == "" {
		return fmt.Errorf("contact recipient is not configured")
	}
	role := "general"
	if kind == "abuse" || kind == "dmca" {
		role = "abuse"
	}
	if s.hasWebhookForRole(role) {
		if err := s.queueWebhookEvent(ctx, notify.WebhookEvent{
			Role: role, Event: "contact." + kind + ".received", Subject: "Contact submission received",
			Body:     "A " + kind + " contact submission was received. Review it in the configured contact mailbox.",
			Severity: "info", Timestamp: time.Now().UTC(),
		}); err != nil {
			return err
		}
	}
	return s.sendContactMail(ctx, recipient, "["+s.Config.Server.ApplicationName+" contact] "+subject, body, replyTo)
}

func (s *Server) sendContactMail(ctx context.Context, recipient, subject, body, replyTo string) error {
	mailCfg := s.Config.Server.Notifications.Email
	fromEmail := strings.TrimSpace(mailCfg.From.Email)
	if fromEmail == "" {
		parts := strings.SplitN(recipient, "@", 2)
		if len(parts) == 2 {
			fromEmail = "no-reply@" + parts[1]
		}
	}
	if fromEmail == "" {
		return fmt.Errorf("contact sender address is not configured")
	}
	fromName := strings.TrimSpace(mailCfg.From.Name)
	if fromName == "" {
		fromName = s.Config.Server.ApplicationName
	}
	smtp, available := s.Config.SMTPTransport()
	if !available {
		return fmt.Errorf("SMTP transport is unavailable")
	}
	return notify.SendWithReplyTo(ctx, notify.SMTPConfig{Host: smtp.Host, Port: smtp.Port, Username: smtp.Username, Password: smtp.Password, TLS: smtp.TLS}, fromName+" <"+fromEmail+">", recipient, replyTo, subject, body)
}
