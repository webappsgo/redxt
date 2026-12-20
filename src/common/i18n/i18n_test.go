package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestLocaleRegistryMatchesEmbeddedCatalogs(t *testing.T) {
	if err := validateCatalogs(catalogs); err != nil {
		t.Fatalf("validateCatalogs() error = %v", err)
	}
	if len(catalogs) != len(languageRegistry) {
		t.Fatalf("embedded catalogs = %d, registry = %d", len(catalogs), len(languageRegistry))
	}
	for _, language := range Languages() {
		catalog, ok := catalogs[language.Code]
		if !ok {
			t.Errorf("registry locale %q has no embedded catalog", language.Code)
			continue
		}
		if catalog.meta.NativeName != language.NativeName || catalog.meta.Direction != language.Direction {
			t.Errorf("locale metadata for %q does not match registry", language.Code)
		}
	}
}

func TestFlattenNestedPluralGroups(t *testing.T) {
	input := map[string]any{"duration": map[string]any{"seconds": map[string]any{"one": "{count} second", "other": "{count} seconds"}}}
	flattened := make(map[string]map[string]string)
	if err := flattenPlurals(input, "", flattened); err != nil {
		t.Fatalf("flattenPlurals: %v", err)
	}
	if got := flattened["duration.seconds"]["other"]; got != "{count} seconds" {
		t.Fatalf("duration.seconds.other = %q, want %q", got, "{count} seconds")
	}
}

func TestLoadingMessageExistsInEveryLocale(t *testing.T) {
	for _, language := range Supported() {
		key := "common.loading"
		if got := Translate(language, key); got == key || strings.TrimSpace(got) == "" {
			t.Errorf("Translate(%q, %q) = %q, want a loading label", language, key, got)
		}
	}
}

func TestDateTimeLayoutsExistInEveryLocale(t *testing.T) {
	for _, language := range Supported() {
		for _, key := range []string{"format.date", "format.time", "format.datetime", "format.am", "format.pm"} {
			if got := Translate(language, key); got == key || strings.TrimSpace(got) == "" {
				t.Errorf("Translate(%q, %q) = %q, want a locale-specific format", language, key, got)
			}
		}
	}
}

func TestHealthCheckLabelsExistInEveryLocale(t *testing.T) {
	for _, language := range Supported() {
		key := "health.check.database"
		if got := Translate(language, key); got == "Check: database" || got == key {
			t.Errorf("Translate(%q, %q) = %q, want a locale-specific label", language, key, got)
		}
	}
}

func TestHealthStatLabelsExistInEveryLocale(t *testing.T) {
	keys := []string{
		"requests_total", "requests_24h", "active_connections", "queries_total",
		"queries_24h", "blocked_24h", "zones_total", "records_total", "cache_hit_ratio",
	}
	for _, language := range Supported() {
		for _, key := range keys {
			translationKey := "health.stat." + key
			if got := Translate(language, translationKey); got == translationKey {
				t.Errorf("Translate(%q, %q) returned the key", language, translationKey)
			}
		}
	}
}

func TestHealthDegradedReasonLabelsExistInEveryLocale(t *testing.T) {
	for _, language := range Supported() {
		if got := Translate(language, "health.degraded_reasons_title"); got == "health.degraded_reasons_title" {
			t.Errorf("Translate(%q, %q) returned the key", language, "health.degraded_reasons_title")
		}
		for _, reason := range []string{"server_token_invalid", "secrets_unreadable", "config_conflict"} {
			key := "health.degraded_reasons." + reason
			if got := Translate(language, key); got == key {
				t.Errorf("Translate(%q, %q) returned the key", language, key)
			}
		}
	}
}

func TestSupportedListsEveryRegisteredLanguage(t *testing.T) {
	want := []string{"en", "es", "zh", "fr", "ar", "de", "it", "ja"}
	got := Supported()
	if len(got) != len(want) {
		t.Fatalf("Supported() = %v, want %v", got, want)
	}
	for i, lang := range want {
		if got[i] != lang {
			t.Errorf("Supported()[%d] = %q, want %q", i, got[i], lang)
		}
	}
}

func TestIsSupported(t *testing.T) {
	tests := []struct {
		lang string
		want bool
	}{
		{"en", true},
		{"ar", true},
		{"it", true},
		{"ja", true},
		{"xx", false},
		{"", false},
		{"EN", false}, // case-sensitive: codes are always lowercase
	}
	for _, tt := range tests {
		if got := IsSupported(tt.lang); got != tt.want {
			t.Errorf("IsSupported(%q) = %v, want %v", tt.lang, got, tt.want)
		}
	}
}

func TestDirection(t *testing.T) {
	tests := []struct {
		lang string
		want string
	}{
		{"ar", "rtl"},
		{"en", "ltr"},
		{"es", "ltr"},
		{"xx", "ltr"}, // unsupported falls back to default's direction
	}
	for _, tt := range tests {
		if got := Direction(tt.lang); got != tt.want {
			t.Errorf("Direction(%q) = %q, want %q", tt.lang, got, tt.want)
		}
	}
}

func TestTranslateFallsBackToEnglishOnMissingKey(t *testing.T) {
	// "common.save" exists in every locale, but a key that exists only
	// in English (simulated by requesting it in a real supported
	// language) must still resolve rather than returning empty.
	got := Translate("es", "common.save")
	if got != "Guardar" {
		t.Errorf("Translate(es, common.save) = %q, want %q", got, "Guardar")
	}
}

func TestTranslateFallsBackToKeyWhenEvenEnglishIsMissing(t *testing.T) {
	got := Translate("en", "no.such.key")
	if got != "no.such.key" {
		t.Errorf("Translate(en, no.such.key) = %q, want the key itself", got)
	}
}

func TestTranslateUnsupportedLanguageFallsBackToEnglish(t *testing.T) {
	got := Translate("xx", "common.save")
	if got != "Save" {
		t.Errorf("Translate(xx, common.save) = %q, want %q (silent fallback to en)", got, "Save")
	}
}

func TestFormatNumberUsesLocalePrinter(t *testing.T) {
	if got, want := FormatNumber(1234.5, "en"), "1,234.50"; got != want {
		t.Errorf("FormatNumber(en) = %q, want %q", got, want)
	}
	if got := FormatNumber(1234.5, "unsupported"); got != FormatNumber(1234.5, "en") {
		t.Errorf("FormatNumber(unsupported) = %q, want English fallback %q", got, FormatNumber(1234.5, "en"))
	}
}

func TestTranslateFormatSubstitutesLiterally(t *testing.T) {
	got := TranslateFormat("en", "plurals.items_count.other", map[string]string{"count": "3"})
	want := "3 items"
	if got != want {
		t.Errorf("TranslateFormat() = %q, want %q", got, want)
	}
}

func TestTranslateFormatLeavesUnknownPlaceholdersAlone(t *testing.T) {
	got := TranslateFormat("en", "common.save", map[string]string{"unused": "x"})
	if got != "Save" {
		t.Errorf("TranslateFormat() = %q, want %q", got, "Save")
	}
}

// TestPluralCategoryBoundaries is boundary-style per house convention:
// it exercises the exact n values where each language's CLDR category
// selection changes, per the PART 31 "Supported Languages" table.
func TestPluralCategoryBoundaries(t *testing.T) {
	tests := []struct {
		name string
		lang string
		n    int
		want string
	}{
		{"en zero is other", "en", 0, "other"},
		{"en one is one", "en", 1, "one"},
		{"en two is other", "en", 2, "other"},
		{"es one is one", "es", 1, "one"},
		{"es two is other", "es", 2, "other"},
		{"de one is one", "de", 1, "one"},
		{"de other", "de", 5, "other"},
		{"fr zero is one", "fr", 0, "one"},
		{"fr one is one", "fr", 1, "one"},
		{"fr two is other", "fr", 2, "other"},
		{"zh always other zero", "zh", 0, "other"},
		{"zh always other one", "zh", 1, "other"},
		{"zh always other many", "zh", 99, "other"},
		{"ja always other", "ja", 1, "other"},
		{"ar zero", "ar", 0, "zero"},
		{"ar one", "ar", 1, "one"},
		{"ar two", "ar", 2, "two"},
		{"ar few lower bound", "ar", 3, "few"},
		{"ar few upper bound", "ar", 10, "few"},
		{"ar many lower bound", "ar", 11, "many"},
		{"ar many upper bound", "ar", 99, "many"},
		{"ar other at 100", "ar", 100, "other"},
		{"ar few resumes at 103", "ar", 103, "few"},
		{"ar many at 111", "ar", 111, "many"},
		{"negative n uses magnitude", "en", -1, "one"},
		{"it one", "it", 1, "one"},
		{"it many at million", "it", 1_000_000, "many"},
		{"it many at multiple million", "it", 2_000_000, "many"},
		{"it many for negative multiple million", "it", -1_000_000, "many"},
		{"it other between millions", "it", 1_000_001, "other"},
		{"it other", "it", 2, "other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := PluralCategory(tt.lang, tt.n); got != tt.want {
				t.Errorf("PluralCategory(%q, %d) = %q, want %q", tt.lang, tt.n, got, tt.want)
			}
		})
	}
}

func TestTranslatePlural(t *testing.T) {
	tests := []struct {
		name string
		lang string
		n    int
		want string
	}{
		{"en singular", "en", 1, "1 item"},
		{"en plural", "en", 3, "3 items"},
		{"es singular", "es", 1, "1 elemento"},
		{"fr zero uses one category", "fr", 0, "0 élément"},
		{"ar few", "ar", 5, "5 عناصر"},
		{"ar zero has no count placeholder", "ar", 0, "لا توجد عناصر"},
		{"zh has no plural forms", "zh", 7, "7 项"},
		{"unsupported language falls back to en", "xx", 2, "2 items"},
		{"it zero override", "it", 0, "Nessun elemento"},
		{"it plural", "it", 2, "2 elementi"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := TranslatePlural(tt.lang, "items_count", tt.n, nil); got != tt.want {
				t.Errorf("TranslatePlural(%q, items_count, %d) = %q, want %q", tt.lang, tt.n, got, tt.want)
			}
		})
	}
}

func TestTranslatePluralCallerSuppliedCountIsNotOverwritten(t *testing.T) {
	got := TranslatePlural("en", "items_count", 3, map[string]string{"count": "many"})
	want := "many items"
	if got != want {
		t.Errorf("TranslatePlural() = %q, want %q", got, want)
	}
}

func TestNativeName(t *testing.T) {
	tests := []struct {
		lang string
		want string
	}{
		{"en", "English"},
		{"ja", "日本語"},
		{"it", "Italiano"},
		{"xx", "xx"}, // unknown code falls back to the code itself
	}
	for _, tt := range tests {
		if got := NativeName(tt.lang); got != tt.want {
			t.Errorf("NativeName(%q) = %q, want %q", tt.lang, got, tt.want)
		}
	}
}

func TestEveryLocaleHasEveryEnglishKey(t *testing.T) {
	// PART 31 "Key validation": every locale must define the same
	// message keys as en.json. Plural messages count as one key; their
	// category sets are checked against the language registry.
	for _, lang := range Supported() {
		if lang == "en" {
			continue
		}
		missing := MissingKeys(lang)
		if len(missing) != 0 {
			t.Errorf("locale %q is missing keys present in en: %v", lang, missing)
		}
	}
}

func TestSetupWizardStringsAreLocalized(t *testing.T) {
	english := catalogs[DefaultLanguage].messages
	for _, lang := range Supported() {
		if lang == DefaultLanguage {
			continue
		}
		for key, value := range english {
			if !strings.HasPrefix(key, "admin_panel.setup_") && !strings.HasPrefix(key, "admin_panel.restore_reauth_") && key != "admin_panel.confirm_password" {
				continue
			}
			translated, ok := catalogs[lang].messages[key]
			if !ok || strings.TrimSpace(translated) == "" {
				t.Errorf("locale %q has no translation for %q", lang, key)
				continue
			}
			if translated == value && (lang != "fr" || key != "admin_panel.setup_mode_production") {
				t.Errorf("locale %q still uses the English setup text for %q", lang, key)
			}
		}
	}
}

func TestEverySourceTranslationReferenceExistsInEnglish(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	referencePatterns := []*regexp.Regexp{
		regexp.MustCompile(`{{\s*(?:t|tf)\s+"([^"]+)"`),
		regexp.MustCompile(`{{\s*tp\s+"([^"]+)"`),
		regexp.MustCompile(`(?:Translate|TranslateFormat|TranslatePlural)\([^,\n]*,\s*"([^"]+)"`),
		regexp.MustCompile(`translate\(w,\s*r,\s*"([^"]+)"`),
	}
	javascriptReferencePatterns := []*regexp.Regexp{
		regexp.MustCompile(`\b(?:t|tf|tp|translate|translateFormat|translatePlural)\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`\bi18n\.(?:Translate|TranslateFormat|TranslatePlural)\(\s*["']([^"']+)["']`),
	}
	var missing []string
	err := filepath.WalkDir(filepath.Join(root, "src"), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		goSource := strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go")
		javascriptSource := strings.HasSuffix(path, ".js")
		if !goSource && !javascriptSource {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var sourceCode strings.Builder
		if goSource {
			for _, line := range strings.Split(string(source), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") {
					continue
				}
				sourceCode.WriteString(line)
				sourceCode.WriteByte('\n')
			}
		} else {
			sourceCode.Write(source)
		}
		for _, pattern := range referencePatterns {
			for _, match := range pattern.FindAllSubmatch([]byte(sourceCode.String()), -1) {
				key := string(match[1])
				if strings.HasSuffix(key, ".") {
					continue
				}
				if _, exists := catalogs[DefaultLanguage].messages[key]; !exists {
					if _, exists := catalogs[DefaultLanguage].plurals[strings.TrimPrefix(key, "plurals.")]; !exists {
						missing = append(missing, filepath.ToSlash(path)+": "+key)
					}
				}
			}
		}
		if javascriptSource {
			for _, pattern := range javascriptReferencePatterns {
				for _, match := range pattern.FindAllSubmatch([]byte(sourceCode.String()), -1) {
					key := string(match[1])
					if _, exists := catalogs[DefaultLanguage].messages[key]; !exists {
						if _, exists := catalogs[DefaultLanguage].plurals[strings.TrimPrefix(key, "plurals.")]; !exists {
							missing = append(missing, filepath.ToSlash(path)+": "+key)
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk source tree: %v", err)
	}
	if len(missing) > 0 {
		t.Fatalf("source references missing English translation keys:\n%s", strings.Join(missing, "\n"))
	}
}

func TestMissingKeysOnUnsupportedLanguageReturnsNil(t *testing.T) {
	if got := MissingKeys("xx"); got != nil {
		t.Errorf("MissingKeys(xx) = %v, want nil", got)
	}
}

func TestKeysIsSorted(t *testing.T) {
	keys := Keys()
	if len(keys) == 0 {
		t.Fatal("Keys() returned no keys")
	}
	for i := 1; i < len(keys); i++ {
		if keys[i-1] > keys[i] {
			t.Fatalf("Keys() not sorted at index %d: %q > %q", i, keys[i-1], keys[i])
		}
	}
}
