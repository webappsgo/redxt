// Package i18n implements the string-table translation engine required
// by AI.md PART 31. It is shared by every binary so all present the same
// translations for each language.
//
// Translation is literal `{variable}` substring replacement, never
// fmt.Sprintf. Locale metadata and messages are embedded in the binary,
// and the language registry is checked against every embedded catalog.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

//go:embed locales/*.json
var localeFS embed.FS

// DefaultLanguage is the final fallback language.
const DefaultLanguage = "en"

// Language is the single registry entry for a supported locale.
type Language struct {
	Code             string
	Name             string
	NativeName       string
	Direction        string
	PluralCategories []string
	Required         bool
}

// languageRegistry is the single source of supported-language metadata.
// Its order also fixes the deterministic order returned by Supported.
var languageRegistry = []Language{
	{Code: "en", Name: "English", NativeName: "English", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "es", Name: "Spanish", NativeName: "Español", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "zh", Name: "Chinese", NativeName: "中文", Direction: "ltr", PluralCategories: []string{"other"}},
	{Code: "fr", Name: "French", NativeName: "Français", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "ar", Name: "Arabic", NativeName: "العربية", Direction: "rtl", PluralCategories: []string{"zero", "one", "two", "few", "many", "other"}, Required: true},
	{Code: "de", Name: "German", NativeName: "Deutsch", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "it", Name: "Italian", NativeName: "Italiano", Direction: "ltr", PluralCategories: []string{"one", "many", "other"}, Required: true},
	{Code: "ja", Name: "Japanese", NativeName: "日本語", Direction: "ltr", PluralCategories: []string{"other"}},
}

type localeMetadata struct {
	Language    string   `json:"language"`
	Name        string   `json:"name"`
	NativeName  string   `json:"native_name"`
	Direction   string   `json:"direction"`
	Version     string   `json:"version"`
	Translators []string `json:"translators,omitempty"`
}

type localeCatalog struct {
	meta     localeMetadata
	messages map[string]string
	plurals  map[string]map[string]string
}

var pluralNames = map[plural.Form]string{
	plural.Zero: "zero", plural.One: "one", plural.Two: "two",
	plural.Few: "few", plural.Many: "many", plural.Other: "other",
}

var catalogs = mustLoadCatalogs()

func mustLoadCatalogs() map[string]localeCatalog {
	files, err := fs.ReadDir(localeFS, "locales")
	if err != nil {
		panic("i18n: cannot read embedded locale directory: " + err.Error())
	}
	registered := make(map[string]Language, len(languageRegistry))
	for _, language := range languageRegistry {
		if language.Code == "" {
			panic("i18n: registry contains an empty language code")
		}
		if _, exists := registered[language.Code]; exists {
			panic("i18n: duplicate registry language " + language.Code)
		}
		registered[language.Code] = language
	}
	if _, ok := registered[DefaultLanguage]; !ok {
		panic("i18n: default language is absent from registry")
	}

	fileCodes := make(map[string]struct{}, len(files))
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".json") {
			continue
		}
		code := strings.TrimSuffix(file.Name(), ".json")
		fileCodes[code] = struct{}{}
		if _, ok := registered[code]; !ok {
			panic("i18n: locale file has no registry entry: " + file.Name())
		}
	}
	if len(fileCodes) != len(registered) {
		panic(fmt.Sprintf("i18n: registry has %d languages but embedded locales have %d", len(registered), len(fileCodes)))
	}

	out := make(map[string]localeCatalog, len(languageRegistry))
	for _, language := range languageRegistry {
		if _, ok := fileCodes[language.Code]; !ok {
			panic("i18n: registry language has no embedded locale file: " + language.Code)
		}
		data, err := localeFS.ReadFile("locales/" + language.Code + ".json")
		if err != nil {
			panic("i18n: cannot read locale " + language.Code + ": " + err.Error())
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			panic("i18n: invalid JSON in " + language.Code + ".json: " + err.Error())
		}
		var metadata localeMetadata
		if err := json.Unmarshal(raw["meta"], &metadata); err != nil {
			panic("i18n: invalid metadata in " + language.Code + ".json: " + err.Error())
		}
		if metadata.Language != language.Code || metadata.Name != language.Name || metadata.NativeName != language.NativeName || metadata.Direction != language.Direction || metadata.Version == "" {
			panic("i18n: locale metadata does not match registry for " + language.Code)
		}
		catalog := localeCatalog{
			meta: metadata, messages: make(map[string]string),
			plurals: make(map[string]map[string]string),
		}
		for key, value := range raw {
			if key == "meta" {
				continue
			}
			var node any
			if err := json.Unmarshal(value, &node); err != nil {
				panic("i18n: invalid value in " + language.Code + ".json at " + key + ": " + err.Error())
			}
			if key == "plurals" {
				if err := flattenPlurals(node, "", catalog.plurals); err != nil {
					panic("i18n: invalid plural data in " + language.Code + ".json: " + err.Error())
				}
				continue
			}
			if err := flattenMessages(node, key, catalog.messages); err != nil {
				panic("i18n: invalid message data in " + language.Code + ".json: " + err.Error())
			}
		}
		out[language.Code] = catalog
	}
	if err := validateCatalogs(out); err != nil {
		panic("i18n: " + err.Error())
	}
	return out
}

func flattenMessages(value any, prefix string, out map[string]string) error {
	switch value := value.(type) {
	case string:
		if value == "" {
			return fmt.Errorf("empty translation at %s", prefix)
		}
		out[prefix] = value
	case map[string]any:
		for key, child := range value {
			path := key
			if prefix != "" {
				path = prefix + "." + key
			}
			if err := flattenMessages(child, path, out); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("message %s must be a string or object", prefix)
	}
	return nil
}

func flattenPlurals(value any, prefix string, out map[string]map[string]string) error {
	groups, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("plurals must be an object")
	}
	for key, raw := range groups {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		forms, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("plural message %s must be an object", path)
		}
		if len(forms) == 0 {
			return fmt.Errorf("plural message %s must define at least one form or subgroup", path)
		}
		if isPluralForms(forms) {
			plural := make(map[string]string, len(forms))
			for category, form := range forms {
				text := form.(string)
				if text == "" {
					return fmt.Errorf("plural %s.%s must be a non-empty string", path, category)
				}
				plural[category] = text
			}
			if _, exists := out[path]; exists {
				return fmt.Errorf("duplicate plural message %s", path)
			}
			out[path] = plural
			continue
		}
		if err := flattenPlurals(forms, path, out); err != nil {
			return err
		}
	}
	return nil
}

func isPluralForms(forms map[string]any) bool {
	if len(forms) == 0 {
		return false
	}
	for category, form := range forms {
		switch category {
		case "zero", "one", "two", "few", "many", "other":
		default:
			return false
		}
		if _, ok := form.(string); !ok {
			return false
		}
	}
	return true
}

func validateCatalogs(all map[string]localeCatalog) error {
	english, ok := all[DefaultLanguage]
	if !ok {
		return fmt.Errorf("default locale %s is missing", DefaultLanguage)
	}
	for _, language := range languageRegistry {
		catalog, ok := all[language.Code]
		if !ok {
			return fmt.Errorf("registry locale %s is missing", language.Code)
		}
		for key := range english.messages {
			if _, ok := catalog.messages[key]; !ok {
				return fmt.Errorf("locale %s is missing message %s", language.Code, key)
			}
		}
		for key := range catalog.messages {
			if _, ok := english.messages[key]; !ok {
				return fmt.Errorf("locale %s has orphan message %s", language.Code, key)
			}
		}
		for key := range english.plurals {
			if _, ok := catalog.plurals[key]; !ok {
				return fmt.Errorf("locale %s is missing plural message %s", language.Code, key)
			}
		}
		for key := range catalog.plurals {
			if _, ok := english.plurals[key]; !ok {
				return fmt.Errorf("locale %s has orphan plural message %s", language.Code, key)
			}
		}
		for key, englishForms := range english.plurals {
			forms := catalog.plurals[key]
			allowed := make(map[string]struct{}, len(language.PluralCategories)+1)
			for _, category := range language.PluralCategories {
				allowed[category] = struct{}{}
				if _, ok := forms[category]; !ok {
					return fmt.Errorf("locale %s plural %s is missing category %s", language.Code, key, category)
				}
			}
			for category := range forms {
				if category != "zero" {
					if _, ok := allowed[category]; !ok {
						return fmt.Errorf("locale %s plural %s has orphan category %s", language.Code, key, category)
					}
				}
			}
			for category, text := range forms {
				if err := validatePlaceholders(englishForms, category, text); err != nil {
					return fmt.Errorf("locale %s plural %s.%s: %w", language.Code, key, category, err)
				}
			}
		}
		for key, text := range catalog.messages {
			if err := validateMessagePlaceholders(english.messages[key], text); err != nil {
				return fmt.Errorf("locale %s message %s: %w", language.Code, key, err)
			}
		}
	}
	return nil
}

func validatePlaceholders(englishForms map[string]string, category, translated string) error {
	source, ok := englishForms[category]
	if !ok {
		source = englishForms["other"]
	}
	want := placeholderSet(source)
	got := placeholderSet(translated)
	delete(want, "count")
	delete(got, "count")
	for key := range want {
		if _, ok := got[key]; !ok {
			return fmt.Errorf("missing placeholder {%s}", key)
		}
	}
	for key := range got {
		if _, ok := want[key]; !ok {
			return fmt.Errorf("orphan placeholder {%s}", key)
		}
	}
	return nil
}

func validateMessagePlaceholders(source, translated string) error {
	want := placeholderSet(source)
	got := placeholderSet(translated)
	for key := range want {
		if _, ok := got[key]; !ok {
			return fmt.Errorf("missing placeholder {%s}", key)
		}
	}
	for key := range got {
		if _, ok := want[key]; !ok {
			return fmt.Errorf("orphan placeholder {%s}", key)
		}
	}
	return nil
}

func placeholderSet(text string) map[string]struct{} {
	out := make(map[string]struct{})
	for start := 0; ; {
		i := strings.IndexByte(text[start:], '{')
		if i < 0 {
			break
		}
		start += i + 1
		j := strings.IndexByte(text[start:], '}')
		if j < 0 {
			break
		}
		if j > 0 {
			out[text[start:start+j]] = struct{}{}
		}
		start += j + 1
	}
	return out
}

// Supported returns every language code from the checked registry.
func Supported() []string {
	out := make([]string, 0, len(languageRegistry))
	for _, language := range languageRegistry {
		out = append(out, language.Code)
	}
	return out
}

// RequiredLanguages returns the registry's mandatory baseline locales.
func RequiredLanguages() []string {
	var out []string
	for _, language := range languageRegistry {
		if language.Required {
			out = append(out, language.Code)
		}
	}
	return out
}

// Languages returns a copy of supported-language metadata in registry order.
func Languages() []Language {
	out := make([]Language, len(languageRegistry))
	for i, language := range languageRegistry {
		out[i] = language
		out[i].PluralCategories = append([]string(nil), language.PluralCategories...)
	}
	return out
}

// IsSupported reports whether lang is present in the checked registry.
func IsSupported(lang string) bool {
	_, ok := catalogs[lang]
	return ok
}

// Direction returns a locale's direction, or the default direction for unknown codes.
func Direction(lang string) string {
	if catalog, ok := catalogs[lang]; ok {
		return catalog.meta.Direction
	}
	return catalogs[DefaultLanguage].meta.Direction
}

// NativeName returns a locale's native name, falling back to the unknown code.
func NativeName(lang string) string {
	if catalog, ok := catalogs[lang]; ok {
		return catalog.meta.NativeName
	}
	return lang
}

func resolve(lang string) string {
	if IsSupported(lang) {
		return lang
	}
	return DefaultLanguage
}

func lookup(lang, key string) (string, bool) {
	catalog := catalogs[resolve(lang)]
	if strings.HasPrefix(key, "plurals.") {
		path := strings.TrimPrefix(key, "plurals.")
		parts := strings.Split(path, ".")
		if len(parts) > 1 {
			if value, ok := catalog.plurals[strings.Join(parts[:len(parts)-1], ".")][parts[len(parts)-1]]; ok {
				return value, true
			}
		}
	} else if value, ok := catalog.messages[key]; ok {
		return value, true
	}
	if lang != DefaultLanguage {
		return lookup(DefaultLanguage, key)
	}
	return key, false
}

// Translate returns a message for lang, falling back to English and then the key.
func Translate(lang, key string) string {
	value, _ := lookup(lang, key)
	return value
}

// TranslateFormat substitutes named placeholders literally in a message.
func TranslateFormat(lang, key string, vars map[string]string) string {
	value, _ := lookup(lang, key)
	return substitute(value, vars)
}

// PluralCategory selects the CLDR category for an integer in a registered language.
func PluralCategory(lang string, n int) string {
	lang = resolve(lang)
	if lang == "it" && n%1_000_000 == 0 && n != 0 {
		return "many"
	}
	// CLDR plural rules only need the absolute integer operand, reduced
	// to a bounded value as allowed by x/text for very large integers.
	i := n % 10_000_000
	if i < 0 {
		i = -i
	}
	form := plural.Cardinal.MatchPlural(language.Make(lang), i, 0, 0, 0, 0)
	return pluralNames[form]
}

// FormatNumber returns a two-decimal number formatted for the requested locale.
func FormatNumber(n float64, lang string) string {
	return message.NewPrinter(language.Make(resolve(lang))).Sprintf("%.2f", n)
}

// TranslatePlural selects a message's CLDR plural form, with optional zero override.
func TranslatePlural(lang, key string, n int, vars map[string]string) string {
	resolved := resolve(lang)
	if vars == nil {
		vars = map[string]string{}
	}
	if _, ok := vars["count"]; !ok {
		vars = cloneWithCount(vars, n)
	}
	catalog := catalogs[resolved]
	forms, ok := catalog.plurals[key]
	if !ok {
		if resolved != DefaultLanguage {
			forms = catalogs[DefaultLanguage].plurals[key]
		}
	}
	if n == 0 {
		if value, ok := forms["zero"]; ok {
			return substitute(value, vars)
		}
	}
	if value, ok := forms[PluralCategory(resolved, n)]; ok {
		return substitute(value, vars)
	}
	if value, ok := forms["other"]; ok {
		return substitute(value, vars)
	}
	return "plurals." + key
}

func cloneWithCount(vars map[string]string, n int) map[string]string {
	out := make(map[string]string, len(vars)+1)
	for key, value := range vars {
		out[key] = value
	}
	out["count"] = itoa(n)
	return out
}

func substitute(text string, vars map[string]string) string {
	for name, value := range vars {
		text = strings.ReplaceAll(text, "{"+name+"}", value)
	}
	return text
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	negative := n < 0
	if negative {
		n = -n
	}
	var buffer [20]byte
	i := len(buffer)
	for n > 0 {
		i--
		buffer[i] = byte('0' + n%10)
		n /= 10
	}
	if negative {
		i--
		buffer[i] = '-'
	}
	return string(buffer[i:])
}

// Keys returns sorted message keys; plural messages count as one key.
func Keys() []string {
	keys := make([]string, 0, len(catalogs[DefaultLanguage].messages)+len(catalogs[DefaultLanguage].plurals))
	for key := range catalogs[DefaultLanguage].messages {
		keys = append(keys, key)
	}
	for key := range catalogs[DefaultLanguage].plurals {
		keys = append(keys, "plurals."+key)
	}
	sort.Strings(keys)
	return keys
}

// MissingKeys returns keys present in English but absent from lang.
func MissingKeys(lang string) []string {
	if !IsSupported(lang) {
		return nil
	}
	catalog := catalogs[lang]
	var missing []string
	for _, key := range Keys() {
		if strings.HasPrefix(key, "plurals.") {
			if _, ok := catalog.plurals[strings.TrimPrefix(key, "plurals.")]; !ok {
				missing = append(missing, key)
			}
		} else if _, ok := catalog.messages[key]; !ok {
			missing = append(missing, key)
		}
	}
	return missing
}
