package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

type securityReportRow struct {
	TrackingID string
	Severity   string
	Component  string
	Status     string
	Summary    string
	CreatedAt  time.Time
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
	_, ok := h.requireAdmin(w, r)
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
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecurityreports", "Security reports", nil, "Could not load security reports")
		return
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	reports := make([]securityReportRow, 0)
	for rows.Next() {
		var row securityReportRow
		var encrypted, algorithm string
		var created any
		if err := rows.Scan(&row.TrackingID, &row.Severity, &row.Component, &row.Status, &encrypted, &algorithm, &created); err != nil {
			h.renderErr(w, r, http.StatusInternalServerError, "adminsecurityreports", "Security reports", nil, "Could not load security reports")
			return
		}
		row.CreatedAt = database.ScanTime(created)
		row.Summary = "Encrypted report"
		if plain, err := h.decryptSecurityReportValue(r.Context(), encrypted, algorithm); err == nil {
			var content securityReportContent
			if json.Unmarshal([]byte(plain), &content) == nil && content.Summary != "" {
				row.Summary = content.Summary
			}
		}
		reports = append(reports, row)
	}
	if err := rows.Err(); err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecurityreports", "Security reports", nil, "Could not load security reports")
		return
	}
	h.render(w, r, http.StatusOK, "adminsecurityreports", "Security reports", map[string]any{"Reports": reports, "Status": status})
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
	if !database.ScanTime(disclosure).IsZero() {
		row.DisclosureDate = database.ScanTime(disclosure).UTC().Format("2006-01-02")
	}
	if (algorithm == "aes-256-gcm" && h.decryptSecurityValue == nil) || (algorithm == "pgp" && h.decryptSecurityReport == nil) || (algorithm != "aes-256-gcm" && algorithm != "pgp") {
		h.renderErr(w, r, http.StatusServiceUnavailable, "adminsecurityreport", "Security report", row, "This report encryption format is unavailable")
		return
	}
	plainBody, err := h.decryptSecurityReportValue(r.Context(), bodyEnc, algorithm)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecurityreport", "Security report", row, "Could not decrypt report")
		return
	}
	row.Body = plainBody
	if contactEnc != "" {
		row.Contact, err = h.decryptSecurityValue(contactEnc)
		if err != nil {
			h.renderErr(w, r, http.StatusInternalServerError, "adminsecurityreport", "Security report", row, "Could not decrypt researcher contact")
			return
		}
	}
	h.auditSecurityEvent("security.report_viewed", admin.Username, map[string]any{"tracking_id": id})
	h.render(w, r, http.StatusOK, "adminsecurityreport", "Security report", row)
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
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	id := r.PathValue("tracking_id")
	status := strings.TrimSpace(r.PostFormValue("status"))
	severity := strings.ToLower(strings.TrimSpace(r.PostFormValue("severity")))
	comment := strings.TrimSpace(r.PostFormValue("researcher_comment"))
	disclosure := strings.TrimSpace(r.PostFormValue("disclosure_date"))
	if !validReportStatus(status) || !containsReportSeverity(severity) || !utf8.ValidString(comment) || utf8.RuneCountInString(comment) > 2000 || strings.ContainsAny(comment, "\x00") {
		http.Error(w, "Invalid report update", http.StatusBadRequest)
		return
	}
	if disclosure != "" {
		if _, err := time.Parse("2006-01-02", disclosure); err != nil {
			http.Error(w, "Invalid disclosure date", http.StatusBadRequest)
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
		http.Error(w, "Could not update report", http.StatusBadRequest)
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
	h.render(w, r, http.StatusOK, "adminsecuritypolicy", "Security policy", map[string]string{"Policy": h.config.Server.Security.Policy})
}

func (h *Handler) saveSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	policy := strings.TrimSpace(r.PostFormValue("policy"))
	if len(policy) > 65536 || !utf8.ValidString(policy) || strings.ContainsRune(policy, '\x00') {
		http.Error(w, "Invalid policy", http.StatusBadRequest)
		return
	}
	previous := h.config.Server.Security.Policy
	h.config.Server.Security.Policy = policy
	if err := h.config.Save(); err != nil {
		h.config.Server.Security.Policy = previous
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecuritypolicy", "Security policy", map[string]string{"Policy": previous}, "Could not save security policy")
		return
	}
	if h.audit != nil {
		h.audit("security.policy_updated", admin.Username, map[string]any{"bytes": len(policy)}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/policy?saved=1")
}

type securityThanksAdminEntry struct {
	TrackingID  string
	Credit      string
	Severity    string
	DisclosedOn string
	Visible     bool
	SortOrder   int
}

func (h *Handler) securityThanksPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.securityDB == nil {
		http.NotFound(w, r)
		return
	}
	rows, cancel, err := database.QueryContext(r.Context(), h.securityDB, database.TimeoutSimple,
		`SELECT t.tracking_id, COALESCE(v.credit_override, t.credit), t.severity, t.disclosed_on, COALESCE(v.visible, 1), COALESCE(v.sort_order, 0) FROM security_thanks t LEFT JOIN security_thanks_visibility v ON v.tracking_id = t.tracking_id ORDER BY COALESCE(v.sort_order, 0), t.disclosed_on DESC, t.tracking_id`)
	if err != nil {
		http.Error(w, "Could not load acknowledgments", http.StatusInternalServerError)
		return
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	entries := make([]securityThanksAdminEntry, 0)
	for rows.Next() {
		var entry securityThanksAdminEntry
		var date any
		var visible int
		if err := rows.Scan(&entry.TrackingID, &entry.Credit, &entry.Severity, &date, &visible, &entry.SortOrder); err != nil {
			http.Error(w, "Could not load acknowledgments", http.StatusInternalServerError)
			return
		}
		entry.Visible = visible == 1
		entry.DisclosedOn = database.ScanTime(date).UTC().Format("2006-01-02")
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "Could not load acknowledgments", http.StatusInternalServerError)
		return
	}
	h.render(w, r, http.StatusOK, "adminsecuritythanks", "Security acknowledgments", entries)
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
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	id := r.PathValue("tracking_id")
	credit := strings.TrimSpace(r.PostFormValue("credit"))
	visible := r.PostFormValue("visible") == "1"
	order, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("sort_order")))
	if err != nil || order < -100000 || order > 100000 || utf8.RuneCountInString(credit) > 120 || !utf8.ValidString(credit) || credit == "" {
		http.Error(w, "Invalid acknowledgment", http.StatusBadRequest)
		return
	}
	result, err := database.ExecContext(r.Context(), h.securityDB, database.TimeoutWrite, `INSERT INTO security_thanks_visibility (tracking_id, visible, credit_override, sort_order) SELECT tracking_id, ?, ?, ? FROM security_thanks WHERE tracking_id = ? ON CONFLICT(tracking_id) DO UPDATE SET visible = excluded.visible, credit_override = excluded.credit_override, sort_order = excluded.sort_order`, visible, credit, order, id)
	if err != nil {
		http.Error(w, "Could not update acknowledgment", http.StatusInternalServerError)
		return
	}
	count, err := result.RowsAffected()
	if err != nil {
		http.Error(w, "Could not update acknowledgment", http.StatusInternalServerError)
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
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.securityPGPMetadata == nil {
		http.NotFound(w, r)
		return
	}
	fingerprint, createdAt, expiresAt, active, err := h.securityPGPMetadata(r.Context())
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecuritykeypair", "Security keypair", nil, "Could not load keypair metadata")
		return
	}
	publicKey := ""
	if active && h.securityPGPPublic != nil {
		publicKey, err = h.securityPGPPublic(r.Context())
		if err != nil {
			h.renderErr(w, r, http.StatusInternalServerError, "adminsecuritykeypair", "Security keypair", nil, "Could not load public key")
			return
		}
	}
	h.render(w, r, http.StatusOK, "adminsecuritykeypair", "Security keypair", map[string]any{"Fingerprint": fingerprint, "CreatedAt": createdAt, "ExpiresAt": expiresAt, "Active": active, "PublicKey": publicKey})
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
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	fqdn := ""
	if h.fqdn != nil {
		fqdn = h.fqdn()
	}
	if err := h.generateSecurityPGP(r.Context(), fqdn); err != nil {
		h.renderErr(w, r, http.StatusConflict, "adminsecuritykeypair", "Security keypair", nil, "Could not generate security keypair")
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
	if err := parseForm(r); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	if r.PostFormValue("confirmation") != "DELETE PGP KEY" {
		http.Error(w, "Typed DELETE PGP KEY confirmation is required", http.StatusBadRequest)
		return
	}
	valid, err := security.VerifyPassword(r.PostFormValue("password"), admin.PasswordHash)
	if err != nil || !valid {
		http.Error(w, "Administrator password confirmation failed", http.StatusUnauthorized)
		return
	}
	ip := ""
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	if err := h.deleteSecurityPGP(r.Context()); err != nil {
		if h.audit != nil {
			h.audit("security.keypair_deleted", admin.Username, map[string]any{"ip": ip}, false)
		}
		http.Error(w, "Could not delete security keypair", http.StatusInternalServerError)
		return
	}
	if h.audit != nil {
		h.audit("security.keypair_deleted", admin.Username, map[string]any{"ip": ip}, true)
	}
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
	if err := parseForm(r); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	password := r.PostFormValue("password")
	if reason == "" || utf8.RuneCountInString(reason) > 500 || !utf8.ValidString(reason) || strings.ContainsAny(reason, "\x00\r\n") {
		http.Error(w, "A valid reason is required", http.StatusBadRequest)
		return
	}
	h.privateExportMu.Lock()
	last := h.privateExportTimes[admin.ID]
	if !last.IsZero() && time.Since(last) < time.Hour {
		h.privateExportMu.Unlock()
		http.Error(w, "Private key export is rate limited", http.StatusTooManyRequests)
		return
	}
	h.privateExportMu.Unlock()
	valid, err := security.VerifyPassword(password, admin.PasswordHash)
	if err != nil || !valid {
		http.Error(w, "Administrator password confirmation failed", http.StatusUnauthorized)
		return
	}
	privateKey, err := h.exportSecurityPGP(r.Context())
	if err != nil {
		http.Error(w, "Could not export security private key", http.StatusInternalServerError)
		return
	}
	h.privateExportMu.Lock()
	h.privateExportTimes[admin.ID] = time.Now()
	h.privateExportMu.Unlock()
	ip := ""
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	if h.audit != nil {
		h.audit("security.private_key_exported", admin.Username, map[string]any{"ip": ip, "reason": reason}, true)
	}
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
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := r.ParseMultipartForm(256 << 10); err != nil {
		http.Error(w, "Invalid upload", http.StatusBadRequest)
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	file, _, err := r.FormFile("private_key")
	if err != nil {
		http.Error(w, "A private key file is required", http.StatusBadRequest)
		return
	}
	defer func() { _ = file.Close() }()
	content, err := io.ReadAll(io.LimitReader(file, (256<<10)+1))
	if err != nil || len(content) > 256<<10 {
		http.Error(w, "Invalid private key upload", http.StatusBadRequest)
		return
	}
	password := r.FormValue("password")
	valid, err := security.VerifyPassword(password, admin.PasswordHash)
	if err != nil || !valid {
		http.Error(w, "Administrator password confirmation failed", http.StatusUnauthorized)
		return
	}
	allowMismatch := r.FormValue("allow_mismatch") == "1"
	fqdn := ""
	if h.fqdn != nil {
		fqdn = h.fqdn()
	}
	identityMatches, err := h.importSecurityPGP(r.Context(), string(content), fqdn, allowMismatch)
	if err != nil {
		http.Error(w, "Could not import security private key", http.StatusConflict)
		return
	}
	if !identityMatches && !allowMismatch {
		fingerprint, createdAt, expiresAt, active, metadataErr := h.securityPGPMetadata(r.Context())
		if metadataErr != nil {
			http.Error(w, "Could not load security key metadata", http.StatusInternalServerError)
			return
		}
		h.render(w, r, http.StatusOK, "adminsecuritykeypair", "Security keypair", map[string]any{"Fingerprint": fingerprint, "CreatedAt": createdAt, "ExpiresAt": expiresAt, "Active": active, "ImportWarning": true})
		return
	}
	ip := ""
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	if h.audit != nil {
		h.audit("security.private_key_imported", admin.Username, map[string]any{"ip": ip, "identity_match": identityMatches}, true)
	}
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
	if err := parseForm(r); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	fqdn := ""
	if h.fqdn != nil {
		fqdn = h.fqdn()
	}
	if err := h.rotateSecurityPGP(r.Context(), fqdn); err != nil {
		h.renderErr(w, r, http.StatusConflict, "adminsecuritykeypair", "Security keypair", nil, "Could not rotate security keypair")
		return
	}
	if h.audit != nil {
		h.audit("security.keypair_rotated", admin.Username, map[string]any{"fingerprint": "stored"}, true)
	}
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
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	if err := h.republishSecurityPGP(r.Context()); err != nil {
		h.renderErr(w, r, http.StatusBadGateway, "adminsecuritykeypair", "Security keypair", nil, "Keyserver publication did not complete")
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
