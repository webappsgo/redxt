package offline

import "strings"

// Variant returns a stable cache partition derived only from the rendering
// preferences that can change a public page.
func Variant(theme, language string, essential, preferences, analytics, ccpaOptOut bool) string {
	if theme != "dark" && theme != "light" {
		theme = "auto"
	}
	language = strings.ToLower(strings.TrimSpace(language))
	if language == "" {
		language = "en"
	}
	consent := "e" + bit(essential) + "p" + bit(preferences) + "a" + bit(analytics) + "c" + bit(ccpaOptOut)
	return theme + "." + language + "." + consent
}

func bit(value bool) string {
	if value {
		return "1"
	}
	return "0"
}
