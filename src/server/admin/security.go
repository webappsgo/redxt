package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/rotation"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/securitypolicy"
	"github.com/webappsgo/redxt/src/server/middleware"
)

type securityReportRow struct {
	TrackingID       string
	Severity         string
	Component        string
	Status           string
	Summary          string
	CreatedAt        time.Time
	CreatedAtDisplay string
	CreatedAtRFC3339 string
}

type securityReportDetail struct {
	securityReportRow
	Body             string
	Contact          string
	Comment          string
	DisclosureDate   string
	CreditPreference string
	CreditName       string
	CVERequested     bool
}

func (h *Handler) allowSecurityAction(w http.ResponseWriter, r *http.Request, admin Admin, action string) bool {
	store := middleware.NewSQLStore(h.svc.serverDB.DB, middleware.DefaultRateLimitTimeout)
	identifier := "admin:" + strconv.FormatInt(admin.ID, 10)
	decision, err := store.Allow(identifier, "security_sensitive_action", 5, time.Hour, time.Now())
	if err == nil && decision.Allowed && action == "private_key_export" {
		decision, err = store.Allow(identifier, "security_private_key_export", 1, time.Hour, time.Now())
	}
	if err != nil {
		slog.Error("security action rate limit failed", "action", action, "error", err)
		h.auditSecurityAction(r, admin, action, "", false)
		http.Error(w, h.translate(w, r, "admin_security.action_rate_limit_unavailable"), http.StatusServiceUnavailable)
		return false
	}
	if !decision.Allowed {
		h.auditSecurityAction(r, admin, action, "", false)
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(decision.RetryAfter.Seconds()))))
		http.Error(w, h.translate(w, r, "admin_security.action_rate_limit_exceeded"), http.StatusTooManyRequests)
		return false
	}
	return true
}

func (h *Handler) auditSecurityAction(r *http.Request, admin Admin, action, reason string, success bool) {
	if h.audit == nil {
		return
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	events := map[string]string{
		"private_key_export":         "security.private_key_exported",
		"private_key_import":         "security.private_key_imported",
		"keypair_delete":             "security.keypair_deleted",
		"keypair_rotate":             "security.keypair_rotated",
		"installation_secret_rotate": "security.installation_secret_rotated",
		"encryption_key_rotate":      "security.encryption_key_rotated",
	}
	details := map[string]any{"action": action, "admin_id": admin.ID, "ip": ip, "reason": reason, "success": success}
	h.audit(events[action], admin.Username, details, success)
}

func (h *Handler) securityEncryptionPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.render(w, r, http.StatusOK, "adminsecurityencryption", h.translate(w, r, "admin_security.encryption_key_title"), nil)
}

func (h *Handler) rotateInstallationSecretPage(w http.ResponseWriter, r *http.Request) {
	h.rotateSecretPage(w, r, "installation_secret_rotate", h.rotateInstallationSecret, "/security/keypair")
}

func (h *Handler) rotateEncryptionKeyPage(w http.ResponseWriter, r *http.Request) {
	h.rotateSecretPage(w, r, "encryption_key_rotate", h.rotateEncryptionKey, "/security/encryption")
}

func (h *Handler) rotateSecretPage(w http.ResponseWriter, r *http.Request, action string, rotate func(context.Context, string, string, string) error, page string) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if rotate == nil {
		http.NotFound(w, r)
		return
	}
	if !h.allowSecurityAction(w, r, admin, action) {
		return
	}
	if err := parseForm(r); err != nil {
		h.auditSecurityAction(r, admin, action, "", false)
		http.Error(w, h.translate(w, r, "admin_security.invalid_form"), http.StatusBadRequest)
		return
	}
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if r.PostFormValue("confirm") != "ROTATE" || !validSensitiveReason(reason) {
		h.auditSecurityAction(r, admin, action, reason, false)
		http.Error(w, h.translate(w, r, "admin_security.valid_action_confirmation_reason_required"), http.StatusBadRequest)
		return
	}
	valid, err := security.VerifyPassword(r.PostFormValue("password"), admin.PasswordHash)
	if err != nil || !valid {
		h.auditSecurityAction(r, admin, action, reason, false)
		http.Error(w, h.translate(w, r, "admin_security.password_confirmation_failed"), http.StatusUnauthorized)
		return
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	if err := rotate(r.Context(), admin.Username, ip, reason); err != nil {
		h.auditSecurityAction(r, admin, action, reason, false)
		messageKey, status := rotationFailureResponse(err)
		http.Error(w, h.translate(w, r, messageKey), status)
		return
	}
	redirect(w, r, h.config.AdminBasePath()+page+"?rotated=1")
}

func rotationFailureResponse(err error) (string, int) {
	switch {
	case errors.Is(err, database.ErrClusterDegraded):
		return "admin_security.rotation_cluster_degraded", http.StatusServiceUnavailable
	case errors.Is(err, database.ErrSecretRotationDatabaseUnavailable):
		return "admin_security.rotation_health_unavailable", http.StatusServiceUnavailable
	case errors.Is(err, database.ErrPreviousEncryptionKeyExists), errors.Is(err, database.ErrPreviousSecretExists):
		return "admin_security.rotation_previous_exists", http.StatusConflict
	case errors.Is(err, rotation.ErrSecretsUnavailable):
		return "admin_security.rotation_secrets_unavailable", http.StatusServiceUnavailable
	default:
		return "admin_security.rotation_failed", http.StatusConflict
	}
}

func validSensitiveReason(reason string) bool {
	length := utf8.RuneCountInString(reason)
	return utf8.ValidString(reason) && length >= 10 && length <= 500 && !strings.ContainsAny(reason, "\x00\r\n")
}

type securityReportContent struct {
	Summary        string `json:"summary"`
	Name           string `json:"name"`
	Email          string `json:"email"`
	ResearcherGPG  string `json:"researcher_gpg"`
	Endpoint       string `json:"endpoint"`
	Steps          string `json:"steps"`
	Impact         string `json:"impact"`
	SuggestedFix   string `json:"suggested_fix"`
	DisclosureDays string `json:"disclosure_days"`
}

func (h *Handler) securityReportsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.securityDB == nil {
		http.NotFound(w, r)
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	query := `SELECT tracking_id, severity, component, status, body_enc, body_alg, created_at FROM security_reports`
	args := []any{}
	if status != "" && validReportStatus(status) {
		query += ` WHERE status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC LIMIT 500`
	rows, cancel, err := database.QueryContext(r.Context(), h.securityDB, database.TimeoutSimple, query, args...)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecurityreports", h.translate(w, r, "admin_security.reports"), nil, h.translate(w, r, "admin_security.reports_load_error"))
		return
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	reports := make([]securityReportRow, 0)
	for rows.Next() {
		var row securityReportRow
		var encrypted, algorithm string
		var created any
		if err := rows.Scan(&row.TrackingID, &row.Severity, &row.Component, &row.Status, &encrypted, &algorithm, &created); err != nil {
			h.renderErr(w, r, http.StatusInternalServerError, "adminsecurityreports", h.translate(w, r, "admin_security.reports"), nil, h.translate(w, r, "admin_security.reports_load_error"))
			return
		}
		row.CreatedAt = database.ScanTime(created)
		row.CreatedAtDisplay = formatAdminAgentTime(row.CreatedAt, lang, zone, dateFormat, timeFormat).Display
		row.CreatedAtRFC3339 = row.CreatedAt.UTC().Format(time.RFC3339)
		row.Summary = h.translate(w, r, "admin_security.encrypted_report")
		if plain, err := h.decryptSecurityReportValue(r.Context(), encrypted, algorithm); err == nil {
			var content securityReportContent
			if json.Unmarshal([]byte(plain), &content) == nil && content.Summary != "" {
				row.Summary = content.Summary
			}
		}
		reports = append(reports, row)
	}
	if err := rows.Err(); err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecurityreports", h.translate(w, r, "admin_security.reports"), nil, h.translate(w, r, "admin_security.reports_load_error"))
		return
	}
	h.render(w, r, http.StatusOK, "adminsecurityreports", h.translate(w, r, "admin_security.reports"), map[string]any{"Reports": reports, "Status": status})
}

func (h *Handler) securityReportDetailPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.securityDB == nil {
		http.NotFound(w, r)
		return
	}
	id := r.PathValue("tracking_id")
	var row securityReportDetail
	var bodyEnc, contactEnc, algorithm string
	var disclosure, created any
	err := database.QueryRowContext(r.Context(), h.securityDB, database.TimeoutSimple, func(q *sql.Row) error {
		return q.Scan(&row.TrackingID, &row.Severity, &row.Component, &row.Status, &bodyEnc, &algorithm, &contactEnc, &row.CreditPreference, &row.CreditName, &row.Comment, &disclosure, &row.CVERequested, &created)
	}, `SELECT tracking_id, severity, component, status, body_enc, body_alg, contact_enc, credit_pref, credit_name, researcher_comment, disclosure_date, cve_requested, created_at FROM security_reports WHERE tracking_id = ?`, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	row.CreatedAt = database.ScanTime(created)
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	row.CreatedAtDisplay = formatAdminAgentTime(row.CreatedAt, lang, zone, dateFormat, timeFormat).Display
	row.CreatedAtRFC3339 = row.CreatedAt.UTC().Format(time.RFC3339)
	if !database.ScanTime(disclosure).IsZero() {
		row.DisclosureDate = database.ScanTime(disclosure).UTC().Format("2006-01-02")
	}
	if (algorithm == "aes-256-gcm" && h.decryptSecurityValue == nil) || (algorithm == "pgp" && h.decryptSecurityReport == nil) || (algorithm != "aes-256-gcm" && algorithm != "pgp") {
		h.renderErr(w, r, http.StatusServiceUnavailable, "adminsecurityreport", h.translate(w, r, "admin_security.report_title"), row, h.translate(w, r, "admin_security.report_encryption_unavailable"))
		return
	}
	plainBody, err := h.decryptSecurityReportValue(r.Context(), bodyEnc, algorithm)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecurityreport", h.translate(w, r, "admin_security.report_title"), row, h.translate(w, r, "admin_security.report_decrypt_error"))
		return
	}
	row.Body = plainBody
	if contactEnc != "" {
		row.Contact, err = h.decryptSecurityValue(contactEnc)
		if err != nil {
			h.renderErr(w, r, http.StatusInternalServerError, "adminsecurityreport", h.translate(w, r, "admin_security.report_title"), row, h.translate(w, r, "admin_security.contact_decrypt_error"))
			return
		}
	}
	h.auditSecurityEvent("security.report_viewed", admin.Username, map[string]any{"tracking_id": id})
	h.render(w, r, http.StatusOK, "adminsecurityreport", h.translate(w, r, "admin_security.report_title"), row)
}

func (h *Handler) auditSecurityEvent(event, actor string, details map[string]any) {
	if h.securityEvent != nil {
		h.securityEvent(event, details)
	}
	if h.audit != nil {
		h.audit(event, actor, details, true)
	}
}

func (h *Handler) decryptSecurityReportValue(ctx context.Context, encrypted, algorithm string) (string, error) {
	switch algorithm {
	case "aes-256-gcm":
		if h.decryptSecurityValue == nil {
			return "", fmt.Errorf("AES report decryption is unavailable")
		}
		return h.decryptSecurityValue(encrypted)
	case "pgp":
		if h.decryptSecurityReport == nil {
			return "", fmt.Errorf("PGP report decryption is unavailable")
		}
		return h.decryptSecurityReport(ctx, encrypted)
	default:
		return "", fmt.Errorf("unsupported report encryption algorithm")
	}
}

func (h *Handler) updateSecurityReport(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.securityDB == nil {
		http.NotFound(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_security.invalid_form"), http.StatusBadRequest)
		return
	}
	id := r.PathValue("tracking_id")
	status := strings.TrimSpace(r.PostFormValue("status"))
	severity := strings.ToLower(strings.TrimSpace(r.PostFormValue("severity")))
	comment := strings.TrimSpace(r.PostFormValue("researcher_comment"))
	disclosure := strings.TrimSpace(r.PostFormValue("disclosure_date"))
	if !validReportStatus(status) || !containsReportSeverity(severity) || !utf8.ValidString(comment) || utf8.RuneCountInString(comment) > 2000 || strings.ContainsAny(comment, "\x00") {
		http.Error(w, h.translate(w, r, "admin_security.invalid_report_update"), http.StatusBadRequest)
		return
	}
	if disclosure != "" {
		if _, err := time.Parse("2006-01-02", disclosure); err != nil {
			http.Error(w, h.translate(w, r, "admin_security.invalid_disclosure_date"), http.StatusBadRequest)
			return
		}
	}
	var oldStatus, creditPref, creditName, oldSeverity, encryptedContact string
	err := database.WithTransaction(r.Context(), h.securityDB, func(tx *sql.Tx) error {
		var closed any
		if err := tx.QueryRowContext(r.Context(), `SELECT status, severity, credit_pref, COALESCE(credit_name, ''), COALESCE(contact_enc, ''), closed_at FROM security_reports WHERE tracking_id = ?`, id).
			Scan(&oldStatus, &oldSeverity, &creditPref, &creditName, &encryptedContact, &closed); err != nil {
			return err
		}
		if !reportTransitionAllowed(oldStatus, status) {
			return fmt.Errorf("invalid report status transition")
		}
		var closedAt any
		if status == "disclosed" || status == "wont_fix" {
			closedAt = database.FormatTime(time.Now().UTC())
		}
		var disclosureValue any
		if disclosure != "" {
			disclosureValue = disclosure
		}
		if _, err := tx.ExecContext(r.Context(), `UPDATE security_reports SET status = ?, severity = ?, researcher_comment = ?, disclosure_date = ?, closed_at = ?, updated_at = ? WHERE tracking_id = ?`, status, severity, comment, disclosureValue, closedAt, database.FormatTime(time.Now().UTC()), id); err != nil {
			return err
		}
		if status == "disclosed" && creditPref != "no" {
			credit := creditName
			if creditPref == "anon" {
				var count int
				if err := tx.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM security_thanks WHERE credit LIKE 'Anonymous Researcher #%'`).Scan(&count); err != nil {
					return err
				}
				credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
			}
			if credit == "" {
				return fmt.Errorf("credit name is missing for opted-in researcher")
			}
			_, err := tx.ExecContext(r.Context(), `INSERT INTO security_thanks (tracking_id, credit, severity, disclosed_on) VALUES (?, ?, ?, ?) ON CONFLICT(tracking_id) DO NOTHING`, id, credit, severity, time.Now().UTC().Format("2006-01-02"))
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_security.report_update_error"), http.StatusBadRequest)
		return
	}
	updateDetails := map[string]any{"tracking_id": id, "old_status": oldStatus, "new_status": status}
	if h.securityEvent != nil {
		h.securityEvent("security.report_updated", updateDetails)
	}
	if h.audit != nil {
		h.audit("security.report_updated", admin.Username, updateDetails, true)
	}
	if encryptedContact != "" && h.decryptSecurityValue != nil && h.securityNotify != nil {
		if contact, err := h.decryptSecurityValue(encryptedContact); err == nil {
			if notifyErr := h.securityNotify(r.Context(), contact, status, comment, disclosure); notifyErr != nil && h.securityEvent != nil {
				h.securityEvent("security.status_notice_failed", map[string]any{"tracking_id": id})
			}
		}
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/reports/"+id+"?saved=1")
}

func (h *Handler) securityPolicyPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.render(w, r, http.StatusOK, "adminsecuritypolicy", h.translate(w, r, "admin_security.disclosure_policy_title"), map[string]string{"Policy": h.effectiveSecurityPolicy()})
}

func (h *Handler) saveSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_security.invalid_form"), http.StatusBadRequest)
		return
	}
	policy := strings.TrimSpace(r.PostFormValue("policy"))
	if len(policy) > 65536 || !utf8.ValidString(policy) || strings.ContainsRune(policy, '\x00') {
		http.Error(w, h.translate(w, r, "admin_security.invalid_policy"), http.StatusBadRequest)
		return
	}
	previous := h.config.Web.Security.Policy
	h.config.Web.Security.Policy = policy
	if err := h.config.Save(); err != nil {
		h.config.Web.Security.Policy = previous
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecuritypolicy", h.translate(w, r, "admin_security.disclosure_policy_title"), map[string]string{"Policy": previous}, h.translate(w, r, "admin_security.policy_save_error"))
		return
	}
	if h.audit != nil {
		h.audit("config.updated", admin.Username, map[string]any{"variables": []string{"web.security_txt.policy"}, "bytes": len(policy)}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/policy?saved=1")
}

func (h *Handler) resetSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	previous := h.config.Web.Security.Policy
	h.config.Web.Security.Policy = ""
	if err := h.config.Save(); err != nil {
		h.config.Web.Security.Policy = previous
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecuritypolicy", h.translate(w, r, "admin_security.disclosure_policy_title"), map[string]string{"Policy": h.effectiveSecurityPolicy()}, h.translate(w, r, "admin_security.policy_reset_error"))
		return
	}
	if h.audit != nil {
		h.audit("config.updated", admin.Username, map[string]any{"variables": []string{"web.security_txt.policy"}, "bytes": 0}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/policy?reset=1")
}

func (h *Handler) effectiveSecurityPolicy() string {
	fqdn := ""
	if h.fqdn != nil {
		fqdn = h.fqdn()
	}
	if strings.TrimSpace(h.config.Web.Security.Policy) == "" {
		return securitypolicy.Default(h.config.Server.ApplicationName, fqdn)
	}
	return securitypolicy.Resolve(h.config.Web.Security.Policy, h.config.Server.ApplicationName, fqdn)
}

type securityThanksAdminEntry struct {
	TrackingID     string
	Credit         string
	Severity       string
	DisclosedOn    string
	DisclosedOnISO string
	Visible        bool
	SortOrder      int
}

func (h *Handler) securityThanksPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.securityDB == nil {
		http.NotFound(w, r)
		return
	}
	rows, cancel, err := database.QueryContext(r.Context(), h.securityDB, database.TimeoutSimple,
		`SELECT t.tracking_id, COALESCE(v.credit_override, t.credit), t.severity, t.disclosed_on, COALESCE(v.visible, 1), COALESCE(v.sort_order, 0) FROM security_thanks t LEFT JOIN security_thanks_visibility v ON v.tracking_id = t.tracking_id ORDER BY COALESCE(v.sort_order, 0), t.disclosed_on DESC, t.tracking_id`)
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_security.thanks_load_error"), http.StatusInternalServerError)
		return
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	lang, _, dateFormat, _ := h.adminDisplaySettings(w, r, admin.ID)
	entries := make([]securityThanksAdminEntry, 0)
	for rows.Next() {
		var entry securityThanksAdminEntry
		var date any
		var visible int
		if err := rows.Scan(&entry.TrackingID, &entry.Credit, &entry.Severity, &date, &visible, &entry.SortOrder); err != nil {
			http.Error(w, h.translate(w, r, "admin_security.thanks_load_error"), http.StatusInternalServerError)
			return
		}
		entry.Visible = visible == 1
		disclosedOn := database.ScanTime(date)
		entry.DisclosedOn = commonformat.FormatDateWithPreferences(disclosedOn, lang, dateFormat)
		entry.DisclosedOnISO = disclosedOn.Format("2006-01-02")
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, h.translate(w, r, "admin_security.thanks_load_error"), http.StatusInternalServerError)
		return
	}
	h.render(w, r, http.StatusOK, "adminsecuritythanks", h.translate(w, r, "admin_security.thanks_title"), entries)
}

func (h *Handler) updateSecurityThanks(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.securityDB == nil {
		http.NotFound(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_security.invalid_form"), http.StatusBadRequest)
		return
	}
	id := r.PathValue("tracking_id")
	credit := strings.TrimSpace(r.PostFormValue("credit"))
	visible := r.PostFormValue("visible") == "1"
	order, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("sort_order")))
	if err != nil || order < -100000 || order > 100000 || utf8.RuneCountInString(credit) > 120 || !utf8.ValidString(credit) || credit == "" {
		http.Error(w, h.translate(w, r, "admin_security.invalid_acknowledgment"), http.StatusBadRequest)
		return
	}
	result, err := database.ExecContext(r.Context(), h.securityDB, database.TimeoutWrite, `INSERT INTO security_thanks_visibility (tracking_id, visible, credit_override, sort_order) SELECT tracking_id, ?, ?, ? FROM security_thanks WHERE tracking_id = ? ON CONFLICT(tracking_id) DO UPDATE SET visible = excluded.visible, credit_override = excluded.credit_override, sort_order = excluded.sort_order`, visible, credit, order, id)
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_security.thanks_update_error"), http.StatusInternalServerError)
		return
	}
	count, err := result.RowsAffected()
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_security.thanks_update_error"), http.StatusInternalServerError)
		return
	}
	if count == 0 {
		http.NotFound(w, r)
		return
	}
	if h.audit != nil {
		h.audit("security.thanks_updated", admin.Username, map[string]any{"tracking_id": id, "visible": visible}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/thanks?saved=1")
}

func (h *Handler) securityKeypairPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.securityPGPMetadata == nil {
		http.NotFound(w, r)
		return
	}
	fingerprint, createdAt, expiresAt, active, err := h.securityPGPMetadata(r.Context())
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecuritykeypair", h.translate(w, r, "admin_security.keypair_title"), nil, h.translate(w, r, "admin_security.keypair_metadata_error"))
		return
	}
	publicKey := ""
	if active && h.securityPGPPublic != nil {
		publicKey, err = h.securityPGPPublic(r.Context())
		if err != nil {
			h.renderErr(w, r, http.StatusInternalServerError, "adminsecuritykeypair", h.translate(w, r, "admin_security.keypair_title"), nil, h.translate(w, r, "admin_security.public_key_load_error"))
			return
		}
	}
	h.renderSecurityKeypairPage(w, r, admin.ID, fingerprint, createdAt, expiresAt, active, publicKey, false)
}

func (h *Handler) renderSecurityKeypairPage(w http.ResponseWriter, r *http.Request, adminID int64, fingerprint string, createdAt, expiresAt time.Time, active bool, publicKey string, importWarning bool) {
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, adminID)
	created := formatAdminAgentTime(createdAt, lang, zone, dateFormat, timeFormat)
	expires := formatAdminAgentTime(expiresAt, lang, zone, dateFormat, timeFormat)
	h.render(w, r, http.StatusOK, "adminsecuritykeypair", h.translate(w, r, "admin_security.keypair_title"), map[string]any{
		"Fingerprint": fingerprint, "CreatedAt": createdAt, "ExpiresAt": expiresAt,
		"CreatedAtDisplay": created.Display, "CreatedAtRFC3339": created.RFC3339,
		"ExpiresAtDisplay": expires.Display, "ExpiresAtRFC3339": expires.RFC3339,
		"Active": active, "PublicKey": publicKey, "ImportWarning": importWarning,
	})
}

func (h *Handler) generateSecurityKeypair(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.generateSecurityPGP == nil {
		http.NotFound(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_security.invalid_form"), http.StatusBadRequest)
		return
	}
	fqdn := ""
	if h.fqdn != nil {
		fqdn = h.fqdn()
	}
	if err := h.generateSecurityPGP(r.Context(), fqdn); err != nil {
		h.renderErr(w, r, http.StatusConflict, "adminsecuritykeypair", h.translate(w, r, "admin_security.keypair_title"), nil, h.translate(w, r, "admin_security.keypair_generate_error"))
		return
	}
	if h.audit != nil {
		h.audit("security.keypair_generated", admin.Username, map[string]any{"fingerprint": "stored"}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/keypair?generated=1")
}

func (h *Handler) deleteSecurityKeypair(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.deleteSecurityPGP == nil {
		http.NotFound(w, r)
		return
	}
	if !h.allowSecurityAction(w, r, admin, "keypair_delete") {
		return
	}
	if err := parseForm(r); err != nil {
		h.auditSecurityAction(r, admin, "keypair_delete", "", false)
		http.Error(w, h.translate(w, r, "admin_security.invalid_form"), http.StatusBadRequest)
		return
	}
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if r.PostFormValue("confirm") != "DELETE PGP KEY" {
		h.auditSecurityAction(r, admin, "keypair_delete", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.delete_confirmation_required"), http.StatusBadRequest)
		return
	}
	if !validSensitiveReason(reason) {
		h.auditSecurityAction(r, admin, "keypair_delete", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.valid_reason_required"), http.StatusBadRequest)
		return
	}
	valid, err := security.VerifyPassword(r.PostFormValue("password"), admin.PasswordHash)
	if err != nil || !valid {
		h.auditSecurityAction(r, admin, "keypair_delete", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.password_confirmation_failed"), http.StatusUnauthorized)
		return
	}
	if err := h.deleteSecurityPGP(r.Context()); err != nil {
		h.auditSecurityAction(r, admin, "keypair_delete", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.keypair_delete_error"), http.StatusInternalServerError)
		return
	}
	h.auditSecurityAction(r, admin, "keypair_delete", reason, true)
	redirect(w, r, h.config.AdminBasePath()+"/security/keypair?deleted=1")
}

func (h *Handler) downloadSecurityPublicKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.securityPGPPublic == nil {
		http.NotFound(w, r)
		return
	}
	publicKey, err := h.securityPGPPublic(r.Context())
	if err != nil || publicKey == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Content-Disposition", `attachment; filename="pgp.pub.asc"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(publicKey))
}

func (h *Handler) exportSecurityPrivateKey(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.exportSecurityPGP == nil {
		http.NotFound(w, r)
		return
	}
	if !h.allowSecurityAction(w, r, admin, "private_key_export") {
		return
	}
	if err := parseForm(r); err != nil {
		h.auditSecurityAction(r, admin, "private_key_export", "", false)
		http.Error(w, h.translate(w, r, "admin_security.invalid_form"), http.StatusBadRequest)
		return
	}
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if r.PostFormValue("confirm") != "EXPORT PGP KEY" || !validSensitiveReason(reason) {
		h.auditSecurityAction(r, admin, "private_key_export", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.valid_action_confirmation_reason_required"), http.StatusBadRequest)
		return
	}
	password := r.PostFormValue("password")
	valid, err := security.VerifyPassword(password, admin.PasswordHash)
	if err != nil || !valid {
		h.auditSecurityAction(r, admin, "private_key_export", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.password_confirmation_failed"), http.StatusUnauthorized)
		return
	}
	privateKey, err := h.exportSecurityPGP(r.Context())
	if err != nil {
		h.auditSecurityAction(r, admin, "private_key_export", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.private_key_export_error"), http.StatusInternalServerError)
		return
	}
	h.auditSecurityAction(r, admin, "private_key_export", reason, true)
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Content-Disposition", `attachment; filename="pgp.priv.asc"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(privateKey))
}

func (h *Handler) importSecurityPrivateKey(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.importSecurityPGP == nil {
		http.NotFound(w, r)
		return
	}
	if !h.allowSecurityAction(w, r, admin, "private_key_import") {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := r.ParseMultipartForm(256 << 10); err != nil {
		h.auditSecurityAction(r, admin, "private_key_import", "", false)
		http.Error(w, h.translate(w, r, "admin_security.invalid_upload"), http.StatusBadRequest)
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if r.FormValue("confirm") != "IMPORT PGP KEY" || !validSensitiveReason(reason) {
		h.auditSecurityAction(r, admin, "private_key_import", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.valid_action_confirmation_reason_required"), http.StatusBadRequest)
		return
	}
	file, _, err := r.FormFile("private_key")
	if err != nil {
		h.auditSecurityAction(r, admin, "private_key_import", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.private_key_file_required"), http.StatusBadRequest)
		return
	}
	defer func() { _ = file.Close() }()
	content, err := io.ReadAll(io.LimitReader(file, (256<<10)+1))
	if err != nil || len(content) > 256<<10 {
		h.auditSecurityAction(r, admin, "private_key_import", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.invalid_private_key_upload"), http.StatusBadRequest)
		return
	}
	password := r.FormValue("password")
	valid, err := security.VerifyPassword(password, admin.PasswordHash)
	if err != nil || !valid {
		h.auditSecurityAction(r, admin, "private_key_import", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.password_confirmation_failed"), http.StatusUnauthorized)
		return
	}
	allowMismatch := r.FormValue("allow_mismatch") == "1"
	fqdn := ""
	if h.fqdn != nil {
		fqdn = h.fqdn()
	}
	identityMatches, err := h.importSecurityPGP(r.Context(), string(content), fqdn, allowMismatch)
	if err != nil {
		h.auditSecurityAction(r, admin, "private_key_import", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.private_key_import_error"), http.StatusConflict)
		return
	}
	if !identityMatches && !allowMismatch {
		h.auditSecurityAction(r, admin, "private_key_import", reason, false)
		fingerprint, createdAt, expiresAt, active, metadataErr := h.securityPGPMetadata(r.Context())
		if metadataErr != nil {
			http.Error(w, h.translate(w, r, "admin_security.keypair_metadata_error"), http.StatusInternalServerError)
			return
		}
		h.renderSecurityKeypairPage(w, r, admin.ID, fingerprint, createdAt, expiresAt, active, "", true)
		return
	}
	h.auditSecurityAction(r, admin, "private_key_import", reason, true)
	redirect(w, r, h.config.AdminBasePath()+"/security/keypair?imported=1")
}

func (h *Handler) rotateSecurityKeypair(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.rotateSecurityPGP == nil {
		http.NotFound(w, r)
		return
	}
	if !h.allowSecurityAction(w, r, admin, "keypair_rotate") {
		return
	}
	if err := parseForm(r); err != nil {
		h.auditSecurityAction(r, admin, "keypair_rotate", "", false)
		http.Error(w, h.translate(w, r, "admin_security.invalid_form"), http.StatusBadRequest)
		return
	}
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if r.PostFormValue("confirm") != "ROTATE PGP KEY" || !validSensitiveReason(reason) {
		h.auditSecurityAction(r, admin, "keypair_rotate", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.valid_action_confirmation_reason_required"), http.StatusBadRequest)
		return
	}
	valid, err := security.VerifyPassword(r.PostFormValue("password"), admin.PasswordHash)
	if err != nil || !valid {
		h.auditSecurityAction(r, admin, "keypair_rotate", reason, false)
		http.Error(w, h.translate(w, r, "admin_security.password_confirmation_failed"), http.StatusUnauthorized)
		return
	}
	fqdn := ""
	if h.fqdn != nil {
		fqdn = h.fqdn()
	}
	if err := h.rotateSecurityPGP(r.Context(), fqdn); err != nil {
		h.auditSecurityAction(r, admin, "keypair_rotate", reason, false)
		h.renderErr(w, r, http.StatusConflict, "adminsecuritykeypair", h.translate(w, r, "admin_security.keypair_title"), nil, h.translate(w, r, "admin_security.keypair_rotate_error"))
		return
	}
	h.auditSecurityAction(r, admin, "keypair_rotate", reason, true)
	redirect(w, r, h.config.AdminBasePath()+"/security/keypair?rotated=1")
}

func (h *Handler) republishSecurityKeypair(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.republishSecurityPGP == nil {
		http.NotFound(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_security.invalid_form"), http.StatusBadRequest)
		return
	}
	if err := h.republishSecurityPGP(r.Context()); err != nil {
		h.renderErr(w, r, http.StatusBadGateway, "adminsecuritykeypair", h.translate(w, r, "admin_security.keypair_title"), nil, h.translate(w, r, "admin_security.keyserver_publish_error"))
		return
	}
	if h.audit != nil {
		h.audit("security.keypair_republished", admin.Username, map[string]any{}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/keypair?published=1")
}

func validReportStatus(status string) bool {
	return status == "received" || status == "triaged" || status == "confirmed" || status == "patching" || status == "disclosed" || status == "wont_fix"
}

func containsReportSeverity(value string) bool {
	return value == "critical" || value == "high" || value == "medium" || value == "low" || value == "informational"
}

func reportTransitionAllowed(old, next string) bool {
	if old == next {
		return true
	}
	if old == "disclosed" || old == "wont_fix" {
		return false
	}
	if next == "wont_fix" {
		return true
	}
	order := map[string]int{"received": 0, "triaged": 1, "confirmed": 2, "patching": 3, "disclosed": 4}
	return order[next] > order[old]
}
