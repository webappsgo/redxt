package admin

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
)

type blockedIPView struct {
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         string     `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
	BlockedBy    string     `json:"blocked_by,omitempty"`
}

type blockedIPRecord struct {
	view   blockedIPView
	cidr   string
	source string
}

func (h *Handler) apiBlockedIPs(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if h.securityDB == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	base := strings.TrimSuffix(h.config.APIBasePath()+h.config.AdminBasePath(), "/") + "/security/blocked-ips"
	if r.URL.Path == base {
		switch r.Method {
		case http.MethodGet:
			h.listBlockedIPs(w, r)
		case http.MethodPost:
			if h.allowlistWriteAllowed(w, auth) {
				h.addBlockedIP(w, r, auth)
			}
		default:
			w.Header().Set("Allow", "GET, POST")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		}
		return
	}
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, base+"/"), "/")
	if path == "bulk" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		if h.allowlistWriteAllowed(w, auth) {
			h.bulkUnblockIPs(w, r, auth)
		}
		return
	}
	if path == "export" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		h.exportBlockedIPs(w, r)
		return
	}
	if path == "expired" {
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		if h.allowlistWriteAllowed(w, auth) {
			h.purgeExpiredBlockedIPs(w, r, auth)
		}
		return
	}
	ip, cidr, err := blockedIPPathValue(path)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.getBlockedIP(w, r, cidr)
	case http.MethodDelete:
		if h.allowlistWriteAllowed(w, auth) {
			h.removeBlockedIP(w, r, ip, cidr, auth)
		}
	case http.MethodPatch:
		if h.allowlistWriteAllowed(w, auth) {
			h.updateBlockedIP(w, r, ip, cidr, auth)
		}
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) listBlockedIPs(w http.ResponseWriter, r *http.Request) {
	blocks, err := h.readBlockedIPs(r)
	if err != nil {
		blockedIPsError("list", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	views := make([]blockedIPView, 0, len(blocks))
	for _, block := range blocks {
		views = append(views, block.view)
	}
	_ = apierror.SendOK(w, map[string]any{"blocks": views})
}

func (h *Handler) getBlockedIP(w http.ResponseWriter, r *http.Request, cidr string) {
	block, err := h.readBlockedIP(r, cidr)
	if errors.Is(err, sql.ErrNoRows) {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if err != nil {
		blockedIPsError("get", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, block.view)
}

func (h *Handler) addBlockedIP(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	var input struct {
		IP       string `json:"ip"`
		Reason   string `json:"reason"`
		Duration string `json:"duration"`
	}
	if err := decodeBlockedIPJSON(w, r, &input); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	ip, cidr, err := normalizeBlockedIP(input.IP)
	if err != nil || utf8.RuneCountInString(input.Reason) > 500 {
		sendBlockedIPValidationError(w)
		return
	}
	reason := strings.TrimSpace(input.Reason)
	if reason == "" {
		reason = "manual"
	}
	var expires any
	blockType := "permanent"
	if input.Duration != "" {
		duration, ok := parseBlockedIPDuration(input.Duration)
		if !ok {
			sendBlockedIPValidationError(w)
			return
		}
		expires = database.FormatTime(time.Now().UTC().Add(duration))
		blockType = "temporary"
	}
	actor, blockedBy, ok := h.blockedIPActor(w, r, auth)
	if !ok {
		return
	}
	now := time.Now().UTC()
	var changed int64
	err = database.WithTransaction(r.Context(), h.securityDB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(r.Context(),
			`INSERT INTO ip_block_history (cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at)
			 SELECT cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at FROM ip_blocks
			 WHERE cidr = ? AND expires_at IS NOT NULL AND expires_at <= ?`, cidr, database.FormatTime(now)); err != nil {
			return err
		}
		result, err := tx.ExecContext(r.Context(),
			`INSERT INTO ip_blocks (cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at)
			 VALUES (?, ?, 'manual', ?, 0, ?, ?, ?)
			 ON CONFLICT(cidr) DO UPDATE SET reason = excluded.reason, source = 'manual', block_type = excluded.block_type,
			 offense_count = 0, created_by = excluded.created_by, created_at = excluded.created_at, expires_at = excluded.expires_at
			 WHERE ip_blocks.expires_at IS NOT NULL AND ip_blocks.expires_at <= ?`,
			cidr, reason, blockType, blockedBy, database.FormatTime(now), expires, database.FormatTime(now))
		if err != nil {
			return err
		}
		changed, _ = result.RowsAffected()
		return nil
	})
	if err != nil {
		blockedIPsError("add", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if changed == 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after add", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	block, err := h.readBlockedIP(r, cidr)
	if err != nil {
		blockedIPsError("read after add", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditAPI(r.Context(), "security.ip_blocked", actor, map[string]any{"ip": ip, "cidr": block.view.CIDR, "reason": reason, "duration": input.Duration, "auto_blocked": false}, true)
	w.WriteHeader(http.StatusCreated)
	_ = apierror.WriteJSON(w, apierror.Response{OK: true, Data: block.view})
}

func (h *Handler) removeBlockedIP(w http.ResponseWriter, r *http.Request, ip, cidr string, auth apiTokenAuth) {
	actor, _, ok := h.blockedIPActor(w, r, auth)
	if !ok {
		return
	}
	var changed int64
	err := database.WithTransaction(r.Context(), h.securityDB, func(tx *sql.Tx) error {
		if err := archiveBlockedIP(r.Context(), tx, cidr, database.FormatTime(time.Now().UTC()), actor); err != nil {
			return err
		}
		result, err := tx.ExecContext(r.Context(), `DELETE FROM ip_blocks WHERE cidr = ?`, cidr)
		if err != nil {
			return err
		}
		changed, _ = result.RowsAffected()
		return nil
	})
	if err != nil {
		blockedIPsError("remove", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if changed == 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after remove", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditAPI(r.Context(), "security.ip_unblocked", actor, map[string]any{"ip": ip, "cidr": cidr, "unblocked_by": actor}, true)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) updateBlockedIP(w http.ResponseWriter, r *http.Request, ip, cidr string, auth apiTokenAuth) {
	var input struct {
		Extend    *string `json:"extend"`
		Permanent *bool   `json:"permanent"`
	}
	if err := decodeBlockedIPJSON(w, r, &input); err != nil || (input.Extend == nil) == (input.Permanent == nil) || input.Permanent != nil && !*input.Permanent {
		sendBlockedIPValidationError(w)
		return
	}
	actor, blockedBy, ok := h.blockedIPActor(w, r, auth)
	if !ok {
		return
	}
	var expiry any
	var blockType string
	if input.Permanent != nil {
		blockType = "permanent"
	} else {
		duration, valid := parseBlockedIPDuration(*input.Extend)
		if !valid {
			sendBlockedIPValidationError(w)
			return
		}
		current, err := h.readBlockedIP(r, cidr)
		if errors.Is(err, sql.ErrNoRows) {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		if err != nil {
			blockedIPsError("read before extend", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		base := time.Now().UTC()
		if current.view.ExpiresAt != nil && current.view.ExpiresAt.After(base) {
			base = *current.view.ExpiresAt
		}
		expires := base.Add(duration)
		expiry = database.FormatTime(expires)
		blockType = "extended"
	}
	result, err := database.ExecContext(r.Context(), h.securityDB, database.TimeoutWrite,
		`UPDATE ip_blocks SET block_type = ?, expires_at = ?, source = CASE WHEN source = 'manual' THEN source ELSE 'auto' END,
		 created_by = CASE WHEN source = 'manual' THEN created_by ELSE ? END WHERE cidr = ?`,
		blockType, expiry, blockedBy, cidr)
	if err != nil {
		blockedIPsError("update", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	changed, _ := result.RowsAffected()
	if changed == 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after update", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	updated, err := h.readBlockedIP(r, cidr)
	if err != nil {
		blockedIPsError("read after update", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	newExpiry := "never"
	if updated.view.ExpiresAt != nil {
		newExpiry = updated.view.ExpiresAt.Format(time.RFC3339)
	}
	h.auditAPI(r.Context(), "security.ip_block_extended", actor, map[string]any{"ip": ip, "cidr": cidr, "new_expiry": newExpiry, "reason": updated.view.Reason}, true)
	_ = apierror.SendOK(w, updated.view)
}

func (h *Handler) bulkUnblockIPs(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	var input struct {
		Action string   `json:"action"`
		IPs    []string `json:"ips"`
	}
	if err := decodeBlockedIPJSON(w, r, &input); err != nil || input.Action != "unblock" || len(input.IPs) == 0 || len(input.IPs) > 500 {
		sendBlockedIPValidationError(w)
		return
	}
	actor, _, ok := h.blockedIPActor(w, r, auth)
	if !ok {
		return
	}
	notFound := make([]string, 0)
	unblocked := 0
	for _, raw := range input.IPs {
		ip, cidr, err := normalizeBlockedIP(strings.ReplaceAll(raw, "_", "/"))
		if err != nil {
			sendBlockedIPValidationError(w)
			return
		}
		var changed int64
		err = database.WithTransaction(r.Context(), h.securityDB, func(tx *sql.Tx) error {
			if err := archiveBlockedIP(r.Context(), tx, cidr, database.FormatTime(time.Now().UTC()), actor); err != nil {
				return err
			}
			result, err := tx.ExecContext(r.Context(), `DELETE FROM ip_blocks WHERE cidr = ?`, cidr)
			if err != nil {
				return err
			}
			changed, _ = result.RowsAffected()
			return nil
		})
		if err != nil {
			blockedIPsError("bulk remove", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if changed == 0 {
			notFound = append(notFound, ip)
			continue
		}
		unblocked++
		h.auditAPI(r.Context(), "security.ip_unblocked", actor, map[string]any{"ip": ip, "cidr": cidr, "unblocked_by": actor}, true)
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after bulk remove", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"unblocked": unblocked, "not_found": notFound})
}

func (h *Handler) purgeExpiredBlockedIPs(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	actor, _, ok := h.blockedIPActor(w, r, auth)
	if !ok {
		return
	}
	now := database.FormatTime(time.Now().UTC())
	var deleted int64
	err := database.WithTransaction(r.Context(), h.securityDB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(r.Context(),
			`INSERT INTO ip_block_history (cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at)
			 SELECT cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at FROM ip_blocks
			 WHERE expires_at IS NOT NULL AND expires_at <= ?`, now); err != nil {
			return err
		}
		result, err := tx.ExecContext(r.Context(), `DELETE FROM ip_blocks WHERE expires_at IS NOT NULL AND expires_at <= ?`, now)
		if err != nil {
			return err
		}
		deleted, _ = result.RowsAffected()
		return nil
	})
	if err != nil {
		blockedIPsError("purge expired", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after purge", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditAPI(r.Context(), "security.expired_ip_blocks_purged", actor, map[string]any{"deleted": deleted}, true)
	_ = apierror.SendOK(w, map[string]any{"deleted": deleted})
}

func (h *Handler) exportBlockedIPs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	blocks, err := h.readBlockedIPs(r)
	if err != nil {
		blockedIPsError("export", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format == "json" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="blocked-ips.json"`)
		_ = json.NewEncoder(w).Encode(blocksToViews(blocks))
		return
	}
	if format != "csv" {
		sendBlockedIPValidationError(w)
		return
	}
	var output bytes.Buffer
	csvWriter := csv.NewWriter(&output)
	_ = csvWriter.Write([]string{"ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by"})
	for _, block := range blocks {
		expires := ""
		if block.view.ExpiresAt != nil {
			expires = block.view.ExpiresAt.Format(time.RFC3339)
		}
		_ = csvWriter.Write([]string{block.view.IP, block.view.CIDR, block.view.Type, block.view.Reason, block.view.BlockedAt.Format(time.RFC3339), expires, strconv.Itoa(block.view.OffenseCount), strconv.FormatBool(block.view.AutoBlocked), block.view.BlockedBy})
	}
	csvWriter.Flush()
	if err := csvWriter.Error(); err != nil {
		blockedIPsError("encode export", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="blocked-ips.csv"`)
	_, _ = w.Write(output.Bytes())
}

func (h *Handler) readBlockedIPs(r *http.Request) ([]blockedIPRecord, error) {
	rows, cancel, err := database.QueryContext(r.Context(), h.securityDB, database.TimeoutSimple,
		`SELECT cidr, reason, block_type, created_at, expires_at, offense_count, source, created_by FROM ip_blocks ORDER BY created_at DESC, cidr`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	blocks := make([]blockedIPRecord, 0)
	for rows.Next() {
		var cidr, reason, blockType, source, createdBy string
		var createdAt, expiresAt any
		var offenses int
		if err := rows.Scan(&cidr, &reason, &blockType, &createdAt, &expiresAt, &offenses, &source, &createdBy); err != nil {
			return nil, err
		}
		blocks = append(blocks, makeBlockedIPRecord(cidr, reason, blockType, createdAt, expiresAt, offenses, source, createdBy))
	}
	return blocks, rows.Err()
}

func (h *Handler) readBlockedIP(r *http.Request, cidr string) (blockedIPRecord, error) {
	var reason, blockType, source, createdBy string
	var createdAt, expiresAt any
	var offenses int
	err := database.QueryRowContext(r.Context(), h.securityDB, database.TimeoutSimple,
		func(row *sql.Row) error {
			return row.Scan(&reason, &blockType, &createdAt, &expiresAt, &offenses, &source, &createdBy)
		},
		`SELECT reason, block_type, created_at, expires_at, offense_count, source, created_by FROM ip_blocks WHERE cidr = ?`, cidr)
	if err != nil {
		return blockedIPRecord{}, err
	}
	return makeBlockedIPRecord(cidr, reason, blockType, createdAt, expiresAt, offenses, source, createdBy), nil
}

func makeBlockedIPRecord(cidr, reason, blockType string, createdAt, expiresAt any, offenses int, source, createdBy string) blockedIPRecord {
	prefix, _ := netip.ParsePrefix(cidr)
	if !prefix.IsValid() {
		addr, _ := netip.ParseAddr(cidr)
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	view := blockedIPView{IP: prefix.Addr().String(), Type: blockType, Reason: reason, BlockedAt: database.ScanTime(createdAt), OffenseCount: offenses, AutoBlocked: source == "auto"}
	if prefix.Bits() != prefix.Addr().BitLen() {
		view.CIDR = prefix.String()
	}
	if expiresAt != nil {
		expires := database.ScanTime(expiresAt)
		view.ExpiresAt = &expires
	} else if view.Type != "permanent" {
		view.Type = "permanent"
	}
	if !view.AutoBlocked {
		view.BlockedBy = createdBy
	}
	return blockedIPRecord{view: view, cidr: cidr, source: source}
}

func (h *Handler) reloadIPBlocks(r *http.Request) error {
	if h.ipBlockLookup == nil {
		return nil
	}
	blocks, err := h.readBlockedIPs(r)
	if err != nil {
		return err
	}
	entries := make([]middleware.IPBlockEntry, 0, len(blocks))
	for _, block := range blocks {
		entries = append(entries, middleware.IPBlockEntry{CIDR: block.cidr, ExpiresAt: block.view.ExpiresAt})
	}
	return h.ipBlockLookup.Load(entries)
}

func archiveBlockedIP(ctx context.Context, tx *sql.Tx, cidr, releasedAt, releasedBy string) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO ip_block_history (cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at, released_at, released_by)
		 SELECT cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at, ?, ? FROM ip_blocks WHERE cidr = ?`,
		releasedAt, releasedBy, cidr)
	return err
}

func (h *Handler) blockedIPActor(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) (string, string, bool) {
	if auth.operator {
		return "operator", "operator", true
	}
	admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return "", "", false
	}
	return admin.Username, strconv.FormatInt(admin.ID, 10), true
}

func decodeBlockedIPJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("invalid media type")
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func normalizeBlockedIP(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(raw); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return addr.String(), netip.PrefixFrom(addr, addr.BitLen()).String(), nil
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return "", "", err
	}
	addr := prefix.Addr().Unmap()
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return "", "", errors.New("invalid mapped IPv4 prefix")
		}
		prefix = netip.PrefixFrom(addr, prefix.Bits()-96)
	}
	prefix = prefix.Masked()
	return prefix.Addr().String(), prefix.String(), nil
}

func blockedIPPathValue(raw string) (string, string, error) {
	return normalizeBlockedIP(strings.ReplaceAll(raw, "_", "/"))
}

func parseBlockedIPDuration(raw string) (time.Duration, bool) {
	if len(raw) < 2 {
		return 0, false
	}
	unit := raw[len(raw)-1]
	if unit != 'm' && unit != 'h' && unit != 'd' {
		return 0, false
	}
	number, err := strconv.Atoi(raw[:len(raw)-1])
	if err != nil || number < 1 {
		return 0, false
	}
	maximum := 0
	unitDuration := time.Duration(0)
	switch unit {
	case 'm':
		maximum, unitDuration = 365*24*60, time.Minute
	case 'h':
		maximum, unitDuration = 365*24, time.Hour
	case 'd':
		maximum, unitDuration = 365, 24*time.Hour
	}
	if number > maximum {
		return 0, false
	}
	duration := time.Duration(number) * unitDuration
	if duration < time.Minute || duration > 365*24*time.Hour {
		return 0, false
	}
	return duration, true
}

func blocksToViews(blocks []blockedIPRecord) []blockedIPView {
	views := make([]blockedIPView, 0, len(blocks))
	for _, block := range blocks {
		views = append(views, block.view)
	}
	return views
}

func blockedIPsError(action string, err error) {
	slog.Error("admin blocked IP operation failed", "action", action, "error", err)
}

func sendBlockedIPValidationError(w http.ResponseWriter) {
	response := apierror.New(apierror.CodeValidationFailed)
	response.HTTPStatusCode = http.StatusUnprocessableEntity
	_ = apierror.SendError(w, response)
}
