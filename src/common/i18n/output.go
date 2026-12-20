package i18n

import (
	"os"
	"strings"

	"golang.org/x/text/language"
)

// ResolveOutputLanguage applies the PART 31 CLI, agent, and server output
// language precedence and folds unsupported language tags to English.
func ResolveOutputLanguage(flagLang, configuredLang string) string {
	if value := strings.TrimSpace(flagLang); value != "" && !strings.EqualFold(value, "auto") {
		return supportedOutputLanguage(value)
	}
	if value := strings.TrimSpace(configuredLang); value != "" && !strings.EqualFold(value, "auto") {
		return supportedOutputLanguage(value)
	}
	for _, name := range []string{"LC_ALL", "LANG"} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return supportedOutputLanguage(value)
		}
	}
	return DefaultLanguage
}

func supportedOutputLanguage(value string) string {
	value = strings.SplitN(value, ".", 2)[0]
	value = strings.SplitN(value, "@", 2)[0]
	value = strings.ReplaceAll(value, "_", "-")
	tag, err := language.Parse(value)
	if err != nil {
		return DefaultLanguage
	}
	base, _ := tag.Base()
	code := strings.ToLower(base.String())
	if !IsSupported(code) {
		return DefaultLanguage
	}
	return code
}
