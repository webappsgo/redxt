package startup

import (
	_ "embed"
	"net/http"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/server/template"
)

//go:embed maintenance.css
var maintenanceCSS []byte

type databaseMaintenancePanel struct {
	config   *config.Config
	pages    *template.Set
	basePath string
	state    func() *health.MaintenanceInfo
}

type maintenancePanelData struct {
	Attempts    int
	Exhausted   bool
	NextAttempt string
}

func newDatabaseMaintenancePanel(cfg *config.Config, state func() *health.MaintenanceInfo) (http.Handler, error) {
	pages, err := template.New()
	if err != nil {
		return nil, err
	}
	return &databaseMaintenancePanel{
		config: cfg, pages: pages, basePath: cfg.AdminBasePath(), state: state,
	}, nil
}

func (h *databaseMaintenancePanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	state := h.state()
	if state == nil {
		state = &health.MaintenanceInfo{SelfHealing: health.SelfHealingInfo{Enabled: true}}
	}
	data := maintenancePanelData{
		Attempts:  state.SelfHealing.Attempts,
		Exhausted: state.SelfHealing.Exhausted,
	}
	if state.SelfHealing.NextAttempt != nil {
		data.NextAttempt = state.SelfHealing.NextAttempt.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	lang := h.config.Server.I18n.DefaultLanguage
	if h.config.Server.I18n.Enabled {
		lang = i18n.LangFromRequestCookie(r, h.config.Server.I18n.CookieName)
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
		Title:       i18n.Translate(lang, "maintenance.title"),
		AppName:     h.config.Server.ApplicationName,
		Language:    lang,
		Base:        h.basePath,
		Theme:       theme,
		Maintenance: true,
		Data:        data,
	}); err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
	}
}
