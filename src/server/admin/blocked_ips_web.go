package admin

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/database"
)

type blockedIPPageEntry struct {
	IP                  string
	CIDR                string
	PathIP              string
	Type                string
	Reason              string
	BlockedAt           adminAgentTimeView
	ExpiresAt           adminAgentTimeView
	ExpiresAtNever      bool
	ExpiryCountdown     string
	OffenseCount        int
	OffenseCountDisplay string
	BlockedBy           string
	AutoBlocked         bool
	HistoryStatus       string
	HistoryReleasedBy   string
	HistoryAt           adminAgentTimeView
}

type blockedIPEventView struct {
	Event     string
	CreatedAt adminAgentTimeView
	Details   string
}

type blockedIPsPageData struct {
	Blocks   []blockedIPPageEntry
	History  []blockedIPPageEntry
	Error    string
	Events   []blockedIPEventView
	Block    blockedIPPageEntry
	AuditURL string
}

func (h *Handler) blockedIPsExportPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.exportBlockedIPs(w, r)
}

func (h *Handler) blockedIPsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	data := h.blockedIPsPageData(w, r, admin.ID)
	page := h.page(w, r, h.translate(w, r, "admin.blocked_ips.title"), data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin.blocked_ips.saved")
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.templates.Render(w, http.StatusOK, "adminblockedips", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) blockedIPDetailPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	formatTime := func(value time.Time) adminAgentTimeView {
		return formatAdminAgentTime(value, lang, zone, dateFormat, timeFormat)
	}
	_, cidr, err := blockedIPPathValue(r.PathValue("ip"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	block, err := h.readBlockedIP(r, cidr)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data := blockedIPsPageData{Block: blockedIPPageEntryFrom(block.view, block.cidr, formatTime, lang, h.translate(w, r, "tokens.expired"))}
	data.AuditURL = h.config.AdminBasePath() + "/logs/audit?q=" + url.QueryEscape(data.Block.IP)
	data.Events, err = h.blockedIPEvents(r.Context(), data.Block.IP, formatTime)
	if err != nil {
		data.Error = h.translate(w, r, "admin.blocked_ips.load_error")
	}
	page := h.page(w, r, h.translate(w, r, "admin.blocked_ips.detail_title"), data)
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.templates.Render(w, http.StatusOK, "adminblockedipdetail", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) blockedIPsPageData(w http.ResponseWriter, r *http.Request, adminID int64) blockedIPsPageData {
	data := blockedIPsPageData{}
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, adminID)
	formatTime := func(value time.Time) adminAgentTimeView {
		return formatAdminAgentTime(value, lang, zone, dateFormat, timeFormat)
	}
	blocks, err := h.readBlockedIPs(r)
	if err != nil {
		blockedIPsError("render page", err)
		data.Error = h.translate(w, r, "admin.blocked_ips.load_list_error")
		return data
	}
	for _, block := range blocks {
		data.Blocks = append(data.Blocks, blockedIPPageEntryFrom(block.view, block.cidr, formatTime, lang, h.translate(w, r, "tokens.expired")))
	}
	history, cancel, err := database.QueryContext(r.Context(), h.securityDB, database.TimeoutSimple,
		`SELECT cidr, reason, block_type, created_at, expires_at, offense_count, source, created_by, released_at, released_by
		 FROM ip_block_history ORDER BY COALESCE(released_at, expires_at, created_at) DESC, id DESC LIMIT 500`)
	if err != nil {
		blockedIPsError("load history", err)
		data.Error = h.translate(w, r, "admin.blocked_ips.load_history_error")
		return data
	}
	defer cancel()
	defer func() { _ = history.Close() }()
	for history.Next() {
		var cidr, reason, blockType, source, createdBy, releasedBy string
		var createdAt, expiresAt, releasedAt any
		var offenses int
		if err := history.Scan(&cidr, &reason, &blockType, &createdAt, &expiresAt, &offenses, &source, &createdBy, &releasedAt, &releasedBy); err != nil {
			data.Error = h.translate(w, r, "admin.blocked_ips.load_history_error")
			return data
		}
		view := makeBlockedIPRecord(cidr, reason, blockType, createdAt, expiresAt, offenses, source, createdBy).view
		entry := blockedIPPageEntryFrom(view, cidr, formatTime, lang, h.translate(w, r, "tokens.expired"))
		if releasedAt != nil {
			entry.HistoryStatus = "released"
			entry.HistoryReleasedBy = releasedBy
			entry.HistoryAt = formatTime(database.ScanTime(releasedAt))
		} else {
			entry.HistoryStatus = "expired"
			entry.HistoryAt = entry.ExpiresAt
		}
		data.History = append(data.History, entry)
	}
	if err := history.Err(); err != nil {
		blockedIPsError("read history", err)
		data.Error = h.translate(w, r, "admin.blocked_ips.load_history_error")
	}
	return data
}

func blockedIPPageEntryFrom(view blockedIPView, cidr string, formatTime func(time.Time) adminAgentTimeView, lang, expiredText string) blockedIPPageEntry {
	displayCIDR := view.CIDR
	if displayCIDR == "" {
		displayCIDR = view.IP
	}
	entry := blockedIPPageEntry{
		IP: view.IP, CIDR: displayCIDR, Type: view.Type, Reason: view.Reason,
		BlockedAt: formatTime(view.BlockedAt), OffenseCount: view.OffenseCount,
		OffenseCountDisplay: commonformat.CountInLanguage(int64(view.OffenseCount), lang),
		BlockedBy:           view.BlockedBy, AutoBlocked: view.AutoBlocked,
	}
	if entry.CIDR == "" {
		entry.PathIP = view.IP
	} else {
		entry.PathIP = strings.ReplaceAll(cidr, "/", "_")
	}
	if view.ExpiresAt == nil {
		entry.ExpiresAtNever = true
	} else {
		entry.ExpiresAt = formatTime(*view.ExpiresAt)
		remaining := time.Until(*view.ExpiresAt).Round(time.Minute)
		if remaining <= 0 {
			entry.ExpiryCountdown = expiredText
		} else {
			entry.ExpiryCountdown = commonformat.DurationInLanguage(remaining, lang)
		}
	}
	return entry
}

func (h *Handler) addBlockedIPPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if parseForm(r) != nil {
		h.renderBlockedIPsError(w, r, http.StatusBadRequest, "admin.blocked_ips.invalid")
		return
	}
	ip, cidr, err := normalizeBlockedIP(r.PostFormValue("ip"))
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if reason == "" {
		reason = "manual"
	}
	if err != nil || len([]rune(reason)) > 500 {
		h.renderBlockedIPsError(w, r, http.StatusUnprocessableEntity, "admin.blocked_ips.invalid")
		return
	}
	durationText := strings.TrimSpace(r.PostFormValue("duration"))
	blockType := "permanent"
	var expires any
	if durationText != "" {
		duration, valid := parseBlockedIPDuration(durationText)
		if !valid {
			h.renderBlockedIPsError(w, r, http.StatusUnprocessableEntity, "admin.blocked_ips.invalid")
			return
		}
		blockType = "temporary"
		expires = database.FormatTime(time.Now().UTC().Add(duration))
	}
	if h.securityDB == nil {
		h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
		return
	}
	actorID := strconv.FormatInt(admin.ID, 10)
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
			cidr, reason, blockType, actorID, database.FormatTime(now), expires, database.FormatTime(now))
		if err != nil {
			return err
		}
		changed, _ = result.RowsAffected()
		return nil
	})
	if err != nil || changed == 0 {
		key, status := "admin.blocked_ips.save_error", http.StatusInternalServerError
		if err == nil {
			key, status = "admin.blocked_ips.duplicate", http.StatusConflict
		}
		h.renderBlockedIPsError(w, r, status, key)
		return
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after page add", err)
		h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
		return
	}
	h.auditAPI(r.Context(), "security.ip_blocked", admin.Username, map[string]any{"ip": ip, "cidr": cidr, "reason": reason, "duration": durationText, "auto_blocked": false}, true)
	redirect(w, r, h.config.AdminBasePath()+"/security/blocked-ips?saved=1")
}

func (h *Handler) deleteBlockedIPPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	ip, cidr, err := blockedIPPathValue(r.PathValue("ip"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := h.unblockPageIP(r.Context(), cidr, admin.Username); err != nil {
		h.renderBlockedIPsError(w, r, http.StatusNotFound, "admin.blocked_ips.not_found")
		return
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after page remove", err)
		h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
		return
	}
	h.auditAPI(r.Context(), "security.ip_unblocked", admin.Username, map[string]any{"ip": ip, "cidr": cidr, "unblocked_by": admin.Username}, true)
	redirect(w, r, h.config.AdminBasePath()+"/security/blocked-ips?saved=1")
}

func (h *Handler) extendBlockedIPPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	ip, cidr, err := blockedIPPathValue(r.PathValue("ip"))
	if err != nil || parseForm(r) != nil {
		h.renderBlockedIPsError(w, r, http.StatusUnprocessableEntity, "admin.blocked_ips.invalid")
		return
	}
	duration, valid := parseBlockedIPDuration(r.PostFormValue("duration"))
	if !valid {
		h.renderBlockedIPsError(w, r, http.StatusUnprocessableEntity, "admin.blocked_ips.invalid")
		return
	}
	current, err := h.readBlockedIP(r, cidr)
	if err != nil {
		h.renderBlockedIPsError(w, r, http.StatusNotFound, "admin.blocked_ips.not_found")
		return
	}
	base := time.Now().UTC()
	if current.view.ExpiresAt != nil && current.view.ExpiresAt.After(base) {
		base = *current.view.ExpiresAt
	}
	expires := base.Add(duration)
	_, err = database.ExecContext(r.Context(), h.securityDB, database.TimeoutWrite,
		`UPDATE ip_blocks SET block_type = 'extended', expires_at = ? WHERE cidr = ?`, database.FormatTime(expires), cidr)
	if err != nil {
		blockedIPsError("extend from page", err)
		h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
		return
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after page extend", err)
		h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
		return
	}
	h.auditAPI(r.Context(), "security.ip_block_extended", admin.Username, map[string]any{"ip": ip, "cidr": cidr, "new_expiry": expires.Format(time.RFC3339), "reason": current.view.Reason}, true)
	redirect(w, r, h.config.AdminBasePath()+"/security/blocked-ips/"+url.PathEscape(strings.ReplaceAll(cidr, "/", "_")))
}

func (h *Handler) makeBlockedIPPermanentPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	ip, cidr, err := blockedIPPathValue(r.PathValue("ip"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	current, err := h.readBlockedIP(r, cidr)
	if err != nil {
		h.renderBlockedIPsError(w, r, http.StatusNotFound, "admin.blocked_ips.not_found")
		return
	}
	if _, err := database.ExecContext(r.Context(), h.securityDB, database.TimeoutWrite,
		`UPDATE ip_blocks SET block_type = 'permanent', expires_at = NULL WHERE cidr = ?`, cidr); err != nil {
		blockedIPsError("make permanent from page", err)
		h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
		return
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after permanent block", err)
		h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
		return
	}
	h.auditAPI(r.Context(), "security.ip_block_extended", admin.Username, map[string]any{"ip": ip, "cidr": cidr, "new_expiry": "never", "reason": current.view.Reason}, true)
	redirect(w, r, h.config.AdminBasePath()+"/security/blocked-ips/"+url.PathEscape(strings.ReplaceAll(cidr, "/", "_")))
}

func (h *Handler) bulkUnblockBlockedIPsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if parseForm(r) != nil || r.PostFormValue("action") != "unblock" || len(r.PostForm["ip"]) == 0 || len(r.PostForm["ip"]) > 500 {
		h.renderBlockedIPsError(w, r, http.StatusUnprocessableEntity, "admin.blocked_ips.invalid")
		return
	}
	selected := make([]struct{ ip, cidr string }, 0, len(r.PostForm["ip"]))
	for _, raw := range r.PostForm["ip"] {
		ip, cidr, err := normalizeBlockedIP(strings.ReplaceAll(raw, "_", "/"))
		if err != nil {
			h.renderBlockedIPsError(w, r, http.StatusUnprocessableEntity, "admin.blocked_ips.invalid")
			return
		}
		selected = append(selected, struct{ ip, cidr string }{ip, cidr})
	}
	for _, entry := range selected {
		if err := h.unblockPageIP(r.Context(), entry.cidr, admin.Username); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			blockedIPsError("bulk remove from page", err)
			h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
			return
		}
		h.auditAPI(r.Context(), "security.ip_unblocked", admin.Username, map[string]any{"ip": entry.ip, "cidr": entry.cidr, "unblocked_by": admin.Username}, true)
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after page bulk remove", err)
		h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/blocked-ips?saved=1")
}

func (h *Handler) deleteExpiredBlockedIPsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	now := database.FormatTime(time.Now().UTC())
	err := database.WithTransaction(r.Context(), h.securityDB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(r.Context(),
			`INSERT INTO ip_block_history (cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at)
			 SELECT cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at FROM ip_blocks WHERE expires_at IS NOT NULL AND expires_at <= ?`, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(r.Context(), `DELETE FROM ip_blocks WHERE expires_at IS NOT NULL AND expires_at <= ?`, now)
		return err
	})
	if err != nil {
		blockedIPsError("purge expired from page", err)
		h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
		return
	}
	if err := h.reloadIPBlocks(r); err != nil {
		blockedIPsError("reload after page purge", err)
		h.renderBlockedIPsError(w, r, http.StatusInternalServerError, "admin.blocked_ips.save_error")
		return
	}
	h.auditAPI(r.Context(), "security.expired_ip_blocks_purged", admin.Username, nil, true)
	redirect(w, r, h.config.AdminBasePath()+"/security/blocked-ips?saved=1")
}

func (h *Handler) unblockPageIP(ctx context.Context, cidr, actor string) error {
	return database.WithTransaction(ctx, h.securityDB, func(tx *sql.Tx) error {
		if err := archiveBlockedIP(ctx, tx, cidr, database.FormatTime(time.Now().UTC()), actor); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM ip_blocks WHERE cidr = ?`, cidr)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func (h *Handler) blockedIPEvents(ctx context.Context, ip string, formatTime func(time.Time) adminAgentTimeView) ([]blockedIPEventView, error) {
	rows, cancel, err := database.QueryContext(ctx, h.securityDB, database.TimeoutSimple,
		`SELECT event, created_at, details FROM audit_log
		 WHERE event IN ('security.ip_blocked', 'security.ip_unblocked', 'security.ip_block_extended')
		 AND (ip_address = ? OR details LIKE ?) ORDER BY created_at DESC LIMIT 100`, ip, "%"+ip+"%")
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	events := make([]blockedIPEventView, 0)
	for rows.Next() {
		var event, details string
		var created any
		if err := rows.Scan(&event, &created, &details); err != nil {
			return nil, err
		}
		events = append(events, blockedIPEventView{Event: event, CreatedAt: formatTime(database.ScanTime(created)), Details: details})
	}
	return events, rows.Err()
}

func (h *Handler) renderBlockedIPsError(w http.ResponseWriter, r *http.Request, status int, key string) {
	admin, _ := h.currentAdmin(r)
	data := h.blockedIPsPageData(w, r, admin.ID)
	data.Error = h.translate(w, r, key)
	page := h.page(w, r, h.translate(w, r, "admin.blocked_ips.title"), data)
	if h.templates == nil {
		http.Error(w, data.Error, status)
		return
	}
	if err := h.templates.Render(w, status, "adminblockedips", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}
