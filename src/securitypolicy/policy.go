// Package securitypolicy builds the default disclosure policy and resolves
// the placeholders accepted in operator-authored policy Markdown.
package securitypolicy

import (
	"fmt"
	"strings"
)

// Default returns the built-in disclosure policy for the supplied application
// name and public host.
func Default(appName, fqdn string) string {
	return fmt.Sprintf("# Scope\nThe %s application served at %s, including its API.\n\n# Out of scope\nDenial of service and volumetric testing, social engineering of operators or users, physical attacks, findings in third-party services or dependencies without an exploitable path here, automated scanner output without a demonstrated impact, and missing best-practice headers on non-sensitive pages.\n\n# Coordinated disclosure\nPlease report privately through /server/security and allow 90 days from the report to publish; the window ends early once a fix is released, and may be extended by agreement.\n\n# Safe harbor\nGood-faith research that follows this policy, avoids privacy violations and service disruption, accesses only what is needed to show the issue and stops when it has done so is authorized, and no legal action will be taken for it.\n\n# Reporting\nA link to /server/security\n", appName, fqdn)
}

// Resolve substitutes the placeholders supported by operator-authored policy
// Markdown without rendering or sanitizing the source.
func Resolve(source, appName, fqdn string) string {
	return strings.ReplaceAll(strings.ReplaceAll(source, "{app_name}", appName), "{fqdn}", fqdn)
}
