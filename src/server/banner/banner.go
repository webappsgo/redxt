// Package banner builds the server's startup lines for the shared renderer.
package banner

import (
	"io"
	"strings"

	"github.com/webappsgo/redxt/src/common/banner"
	"github.com/webappsgo/redxt/src/common/i18n"
)

// ServerBannerInfo contains resolved values used to build the server banner.
type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionURL        string
	I2PURL          string
	SMTPAddress     string
	AdminToken      string
	SetupURL        string
	Lang            string
	ForceColor      *bool
	ConfigColor     *bool
	Emoji           *bool
	Out             io.Writer
}

// Build turns resolved server values into the shared renderer's ordered lines.
func Build(info ServerBannerInfo) banner.Banner {
	t := func(key string) string { return i18n.Translate(info.Lang, key) }
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "development") {
		modeIcon = "🔧"
	} else if strings.HasPrefix(info.AppMode, "debug") {
		modeIcon = "🐛"
	}
	groups := [][]banner.Line{
		{{Plain: info.AppName + " · " + info.Version, Fancy: "🚀 " + info.AppName + " · 📦 " + info.Version}},
		{{Icon: modeIcon, Plain: t("cli.running_in_mode_label") + ": " + info.AppMode}},
	}
	var overlays []banner.Line
	for _, item := range []struct {
		icon string
		key  string
		url  string
	}{
		{icon: "🧅", key: "cli.banner_onion_label", url: info.OnionURL},
		{icon: "🔗", key: "cli.banner_i2p_label", url: info.I2PURL},
		{icon: "📧", key: "cli.banner_smtp_label", url: info.SMTPAddress},
	} {
		if item.url != "" {
			overlays = append(overlays, banner.Line{Icon: item.icon, Plain: t(item.key) + ": " + item.url})
		}
	}
	if len(overlays) > 0 {
		groups = append(groups, overlays)
	}
	var tail []banner.Line
	for _, url := range info.URLs {
		tail = append(tail, banner.Line{Icon: "📡", Plain: t("cli.banner_listening_label") + " " + url})
	}
	tail = append(tail, banner.Line{Icon: "✅", Plain: t("cli.banner_started_label") + " " + info.StartupDatetime})
	groups = append(groups, tail)
	micro := info.AppName
	if len(info.URLs) > 0 {
		micro += " " + info.URLs[0]
	}
	var after []string
	if info.AdminToken != "" {
		after = append(after, t("cli.banner_admin_token_label")+": "+info.AdminToken)
	}
	if info.SetupURL != "" {
		after = append(after, t("cli.banner_setup_url_label")+": "+info.SetupURL)
	}
	return banner.Banner{
		Groups:      groups,
		Micro:       micro,
		After:       after,
		ForceColor:  info.ForceColor,
		ConfigColor: info.ConfigColor,
		Emoji:       info.Emoji,
		Out:         info.Out,
	}
}
