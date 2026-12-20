package startup

import (
	_ "embed"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/server/template"
)

//go:embed maintenance.css
var maintenanceCSS []byte

type databaseMaintenancePanel struct {
	config *config.Config
	pages  *template.Set
	state  func() *health.MaintenanceInfo
}

type maintenancePanelData struct {
	Reason              string
	Message             string
	MissingAdminContact bool
	Since               maintenanceTimestamp
	AttemptsDisplay     string
	SelfHealingEnabled  bool
	Exhausted           bool
	LastAttempt         maintenanceTimestamp
	NextAttempt         maintenanceTimestamp
}

type maintenanceTimestamp struct {
	Display string
	RFC3339 string
}

func newDatabaseMaintenancePanel(cfg *config.Config, state func() *health.MaintenanceInfo) (http.Handler, error) {
	pages, err := template.New()
	if err != nil {
		return nil, err
	}
	return &databaseMaintenancePanel{
		config: cfg, pages: pages, state: state,
	}, nil
}

func (h *databaseMaintenancePanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	state := h.state()
	if state == nil {
		state = &health.MaintenanceInfo{
			Reason:      "database_connection",
			Message:     "Database connection failed",
			SelfHealing: health.SelfHealingInfo{Enabled: true},
		}
	}
	lang := h.config.Server.I18n.DefaultLanguage
	if h.config.Server.I18n.Enabled {
		lang = i18n.LangFromRequestCookie(r, h.config.Server.I18n.CookieName)
	}
	zone := maintenanceTimeZone(h.config, r)
	data := maintenancePanelData{
		Reason:              state.Reason,
		Message:             state.Message,
		MissingAdminContact: strings.TrimSpace(h.config.Server.Contact.Admin.Email) == "",
		SelfHealingEnabled:  state.SelfHealing.Enabled,
		AttemptsDisplay:     commonformat.CountInLanguage(int64(state.SelfHealing.Attempts), lang),
		Exhausted:           state.SelfHealing.Exhausted,
	}
	if !state.Since.IsZero() {
		data.Since = formatMaintenanceTimestamp(state.Since, lang, zone)
	}
	if state.SelfHealing.LastAttempt != nil {
		data.LastAttempt = formatMaintenanceTimestamp(*state.SelfHealing.LastAttempt, lang, zone)
	}
	if state.SelfHealing.NextAttempt != nil {
		data.NextAttempt = formatMaintenanceTimestamp(*state.SelfHealing.NextAttempt, lang, zone)
	}
	theme := "dark"
	if cookie, err := r.Cookie("theme"); err == nil {
		switch cookie.Value {
		case "light", "auto":
			theme = cookie.Value
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if err := h.pages.Render(w, http.StatusServiceUnavailable, "adminmaintenance", template.Page{
		Title:         i18n.Translate(lang, "maintenance.title"),
		DocumentTitle: i18n.Translate(lang, "maintenance.title"),
		AppName:       h.config.Server.ApplicationName,
		Language:      lang,
		Theme:         theme,
		Admin:         true,
		Maintenance:   true,
		Data:          data,
	}); err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
	}
}

func formatMaintenanceTimestamp(value time.Time, lang string, zone *time.Location) maintenanceTimestamp {
	return maintenanceTimestamp{
		Display: commonformat.FormatTimeInZone(value, lang, zone),
		RFC3339: value.UTC().Format(time.RFC3339),
	}
}

func maintenanceTimeZone(cfg *config.Config, r *http.Request) *time.Location {
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if hostname, _, err := net.SplitHostPort(host); err == nil {
		host = hostname
	}
	host = strings.Trim(host, "[]")
	onionAddress := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfg.Server.Tor.OnionAddress), "."))
	if strings.HasSuffix(host, ".onion") || (onionAddress != "" && host == onionAddress) {
		return time.UTC
	}
	name := strings.TrimSpace(os.Getenv("TZ"))
	if name == "" {
		name = "America/New_York"
	}
	zone, err := time.LoadLocation(name)
	if err != nil {
		zone, _ = time.LoadLocation("America/New_York")
	}
	return zone
}
