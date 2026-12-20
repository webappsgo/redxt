package cli

import (
	"strings"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
)

func helpLanguage(requested []string) string {
	if len(requested) == 0 {
		return i18n.ResolveOutputLanguage("", "")
	}
	return i18n.ResolveOutputLanguage(requested[0], "")
}

// Help renders the localized server --help output. name is the actual binary
// name, so a renamed binary documents itself correctly.
func Help(name string, requestedLanguage ...string) string {
	lang := helpLanguage(requestedLanguage)
	return i18n.TranslateFormat(lang, "cli.help_text", map[string]string{
		"program":     name,
		"version":     version.Version(),
		"description": i18n.Translate(lang, "cli.server_description"),
	})
}

// MaintenanceHelp renders the localized --maintenance help. backupDir is the
// resolved backup directory, so the documented default path is accurate.
func MaintenanceHelp(name, backupDir string, requestedLanguage ...string) string {
	lang := helpLanguage(requestedLanguage)
	output := i18n.TranslateFormat(lang, "cli.maintenance_help_text", map[string]string{
		"program":    name,
		"backup_dir": strings.TrimRight(backupDir, "/\\"),
	})
	tokenLine := i18n.Translate(lang, "cli.maintenance_token_line")
	schedulerLine := i18n.Translate(lang, "cli.maintenance_scheduler_line")
	configLine := i18n.Translate(lang, "cli.maintenance_config_line")
	pgpLine := i18n.Translate(lang, "cli.maintenance_pgp_line")
	securityLine := i18n.Translate(lang, "cli.maintenance_security_line")
	if examples := strings.LastIndex(output, "\n\n"); examples >= 0 {
		return output[:examples] + "\n" + pgpLine + "\n" + securityLine + "\n" + tokenLine + "\n" + schedulerLine + "\n" + configLine + output[examples:]
	}
	return output + pgpLine + "\n" + securityLine + "\n" + tokenLine + "\n" + schedulerLine + "\n" + configLine
}

// UpdateHelp renders localized update help and includes Latest only when it
// differs from the current version.
func UpdateHelp(name, current, branch, latest string, requestedLanguage ...string) string {
	lang := helpLanguage(requestedLanguage)
	output := i18n.TranslateFormat(lang, "cli.update_help_text", map[string]string{
		"program": name,
		"version": current,
		"branch":  branch,
	})
	if latest != "" && latest != current {
		output += i18n.TranslateFormat(lang, "cli.update_help_latest", map[string]string{"version": latest})
	}
	return output
}

// ShellHelp renders localized --shell help with the exact shells supported by
// the completion generators this binary ships.
func ShellHelp(name string, requestedLanguage ...string) string {
	return i18n.TranslateFormat(helpLanguage(requestedLanguage), "cli.shell_help_text", map[string]string{
		"program": name,
		"shells":  strings.Join(SupportedShells(), ", "),
	})
}
