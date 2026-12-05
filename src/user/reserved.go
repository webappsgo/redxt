package user

import (
	"strings"

	"golang.org/x/text/unicode/norm"
)

// reservedNames contains the shared route and resource namespace from
// AI.md PART 16, plus names of redxt's project-defined public hosts.
var reservedNames = strings.Fields(`
	api server static assets healthz health status metrics version webhook webhooks
	internal private public well-known cgi-bin tmp temp backup backups debug test dev staging
	null undefined nil true false default index home main
	admin administrator administration root superuser sysadmin sysop system sys operator owner
	staff moderator mod manager management manage console panel cpanel backend config configuration
	wp-admin wp-login phpmyadmin adminer webmaster postmaster hostmaster abuse noreply no-reply
	bot bots anonymous guest everyone nobody me self www mail ftp smtp imap pop ns ns1 ns2 localhost
	login logout register signup signin signout auth oauth callback account accounts profile settings
	dashboard user users org orgs organization organizations team teams group groups password reset
	verify invite invites preferences
	search explore discover trending help support docs documentation about contact terms privacy legal
	security info new edit delete create update all download downloads upload billing sales hello
	graphql mcp swagger rest rpc ws websocket cdn media uploads files images css js fonts img
	.well-known robots.txt sitemap.xml feed.xml rss.xml atom.xml favicon.ico manifest.json humans.txt
	security.txt llms.txt ads.txt feed rss atom sitemap robots favicon manifest browserconfig.xml sw.js
	service-worker.js
	redxt webappsgo dns ddns cve data rdap whoami wpad isatap
`)

var reservedNameSet = func() map[string]struct{} {
	set := make(map[string]struct{}, len(reservedNames))
	for _, name := range reservedNames {
		set[name] = struct{}{}
	}
	return set
}()

var privilegedReservedNames = strings.Fields(`admin administrator administration root superuser sysadmin sysop system sys operator owner staff moderator mod manager management manage console panel cpanel backend config configuration wp-admin wp-login phpmyadmin adminer webmaster postmaster hostmaster abuse noreply no-reply`)

var adminSectionNames = func() map[string]struct{} {
	sections := strings.Fields(`admins agents announcements backup branding breaches cluster compliance database domains email footer info logs maintenance metrics moderation network nodes notifications notify orgs pages privacy reports restart roles scheduler security seo settings setup ssl stats status tracking update updates url users web`)
	set := make(map[string]struct{}, len(sections))
	for _, name := range sections {
		set[name] = struct{}{}
	}
	return set
}()

var reservedExtensions = strings.Fields(`.xml .txt .json .ico .html .htm .php .js .css .map .webmanifest .png .jpg .svg .zip`)

// normalizeReservedName applies the common reserved-name comparison rules.
func normalizeReservedName(raw string) string {
	name := norm.NFKC.String(strings.ToLower(strings.TrimSpace(raw)))
	return strings.TrimPrefix(name, "@")
}

// IsReservedName applies the shared PART 16 reserved-name rules to any
// user, organization, route, resource, or alias name.
func IsReservedName(raw string) bool {
	name := normalizeReservedName(raw)
	if name == "" {
		return false
	}
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return true
	}
	if _, ok := reservedNameSet[name]; ok {
		return true
	}
	for _, extension := range reservedExtensions {
		if strings.HasSuffix(name, extension) {
			return true
		}
	}
	for _, reserved := range privilegedReservedNames {
		if !strings.HasPrefix(name, reserved) {
			continue
		}
		suffix := strings.TrimPrefix(name, reserved)
		if suffix != "" && allDigits(suffix) {
			return true
		}
	}
	return false
}

// IsAdminSectionName reports whether a name collides with a fixed first-level
// Server Admin management route from AI.md PART 17.
func IsAdminSectionName(raw string) bool {
	_, found := adminSectionNames[normalizeReservedName(raw)]
	return found
}

func allDigits(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return value != ""
}
