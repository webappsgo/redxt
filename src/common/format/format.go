// Package format implements AI.md PART 8 "Human-Readable Values": the single
// set of helpers every user-facing surface (web pages, healthz HTML, admin
// panel, error pages, TUI/GUI, pretty console output) uses to render
// durations, sizes, counts and timestamps.
//
// JSON API responses, Prometheus metrics and log files keep raw base units
// (seconds, bytes) and must never call these helpers.
package format

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/i18n"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
	"golang.org/x/text/number"
)

// durationUnit is one entry of the largest-to-smallest duration unit ladder.
type durationUnit struct {
	name    string
	seconds int64
}

// durationUnits is ordered largest first; years are 365 days and months are 30 days.
var durationUnits = []durationUnit{
	{name: "year", seconds: 365 * 24 * 60 * 60},
	{name: "month", seconds: 30 * 24 * 60 * 60},
	{name: "week", seconds: 7 * 24 * 60 * 60},
	{name: "day", seconds: 24 * 60 * 60},
	{name: "hour", seconds: 60 * 60},
	{name: "minute", seconds: 60},
	{name: "second", seconds: 1},
}

// sizeUnits is ordered smallest first, each step a 1024 multiple of the previous.
var sizeUnits = []string{"byte", "kilobyte", "megabyte", "gigabyte", "terabyte", "petabyte"}

// TimestampLayout is the display layout for timestamps, matching the
// `%B %d, %Y at %H:%M:%S %Z` format required by AI.md.
const TimestampLayout = "January 02, 2006 at 15:04:05 MST"

// Duration renders d in English words using the largest fitting unit and at
// most two units, e.g. "1 minute 30 seconds" or "2 days 5 hours". Negative
// durations are rendered from their absolute value with a "-" prefix, and
// anything under one second renders as "0 seconds".
func Duration(d time.Duration) string {
	return DurationInLanguage(d, "en")
}

// DurationInLanguage renders a duration with translated CLDR unit forms.
func DurationInLanguage(d time.Duration, lang string) string {
	return DurationSecondsInLanguage(int64(d/time.Second), lang)
}

// DurationSecondsInLanguage renders whole seconds without duration overflow.
func DurationSecondsInLanguage(seconds int64, lang string) string {
	total := seconds
	negative := false
	if total < 0 {
		negative = true
		total = -total
	}
	if total == 0 {
		return localizeDigits(i18n.TranslatePlural(lang, "duration.seconds", 0, nil), lang)
	}

	var parts []string
	for i, unit := range durationUnits {
		value := total / unit.seconds
		if value == 0 {
			continue
		}
		parts = append(parts, i18n.TranslatePlural(lang, "duration."+unit.name+"s", int(value), nil))
		if i+1 < len(durationUnits) {
			remainder := total % unit.seconds
			if next := remainder / durationUnits[i+1].seconds; next > 0 {
				parts = append(parts, i18n.TranslatePlural(lang, "duration."+durationUnits[i+1].name+"s", int(next), nil))
			}
		}
		break
	}

	out := strings.Join(parts, " ")
	if negative {
		out = "-" + out
	}
	return localizeDigits(out, lang)
}

// FormatTimeInZone applies the locale's date-time layout in an explicit zone.
func FormatTimeInZone(value time.Time, lang string, zone *time.Location) string {
	return localizeTimeText(value.In(normalizeLocation(zone)).Format(i18n.Translate(lang, "format.datetime")), lang)
}

// FormatDateWithPreferences applies an account date override without shifting a calendar date by timezone.
func FormatDateWithPreferences(value time.Time, lang, dateFormat string) string {
	if value.IsZero() {
		return ""
	}
	layout := i18n.Translate(lang, "format.date")
	switch dateFormat {
	case "YYYY-MM-DD":
		layout = "2006-01-02"
	case "MM/DD/YYYY":
		layout = "01/02/2006"
	case "DD/MM/YYYY":
		layout = "02/01/2006"
	}
	return localizeDigits(value.Format(layout), lang)
}

// FormatTimeWithPreferences applies account date/time overrides to locale layouts.
func FormatTimeWithPreferences(value time.Time, lang string, zone *time.Location, dateFormat, timeFormat string) string {
	if dateFormat == "" || dateFormat == "auto" {
		dateFormat = "auto"
	}
	if timeFormat == "" || timeFormat == "auto" {
		timeFormat = "auto"
	}
	if dateFormat == "auto" && timeFormat == "auto" {
		return FormatTimeInZone(value, lang, zone)
	}
	dateLayout := i18n.Translate(lang, "format.date")
	switch dateFormat {
	case "YYYY-MM-DD":
		dateLayout = "2006-01-02"
	case "MM/DD/YYYY":
		dateLayout = "01/02/2006"
	case "DD/MM/YYYY":
		dateLayout = "02/01/2006"
	}
	timeLayout := i18n.Translate(lang, "format.time")
	switch timeFormat {
	case "12h":
		timeLayout = "3:04 PM MST"
	case "24h":
		timeLayout = "15:04 MST"
	}
	return localizeTimeText(value.In(normalizeLocation(zone)).Format(dateLayout+" "+timeLayout), lang)
}

func normalizeLocation(zone *time.Location) *time.Location {
	if zone == nil {
		return time.UTC
	}
	return zone
}

func localizeTimeText(value, lang string) string {
	am := i18n.Translate(lang, "format.am")
	pm := i18n.Translate(lang, "format.pm")
	if am != "format.am" {
		value = strings.ReplaceAll(value, "AM", am)
	}
	if pm != "format.pm" {
		value = strings.ReplaceAll(value, "PM", pm)
	}
	return localizeDigits(value, lang)
}

func localizeDigits(value, lang string) string {
	digits := i18n.Translate(lang, "format.digits")
	if digits == "format.digits" {
		return value
	}
	localized := []rune(digits)
	if len(localized) != 10 {
		return value
	}
	var out strings.Builder
	for _, char := range value {
		if char >= '0' && char <= '9' {
			out.WriteRune(localized[char-'0'])
		} else {
			out.WriteRune(char)
		}
	}
	return out.String()
}

// Size renders a byte count with full unit names on 1024 boundaries, using at
// most one decimal place and dropping a trailing ".0".
func Size(bytes int64) string {
	return SizeInLanguage(bytes, "en")
}

// SizeInLanguage renders bytes with localized units and number conventions.
func SizeInLanguage(bytes int64, lang string) string {
	negative := bytes < 0
	magnitude := uint64(bytes)
	if negative {
		magnitude = uint64(-(bytes + 1)) + 1
	}
	if magnitude < 1024 {
		count := int(magnitude)
		unit := i18n.TranslatePlural(lang, "size.bytes", count, nil)
		result := CountUint64InLanguage(magnitude, lang) + " " + unit
		if negative {
			return "-" + result
		}
		return result
	}

	value := float64(magnitude)
	index := 0
	for value >= 1024 && index < len(sizeUnits)-1 {
		value /= 1024
		index++
	}

	rounded := math.Round(value*10) / 10
	categoryNumber := int(rounded)
	if rounded != math.Trunc(rounded) {
		categoryNumber = 100
	}
	unit := i18n.TranslatePlural(lang, "size."+sizeUnits[index]+"s", categoryNumber, nil)
	valueText := message.NewPrinter(language.Make(lang)).Sprint(number.Decimal(rounded))
	if negative {
		valueText = "-" + valueText
	}
	return valueText + " " + unit
}

// Count renders n with "," thousands separators, e.g. "1,234,567".
func Count(n int64) string {
	return CountInLanguage(n, "en")
}

// CountInLanguage renders n with the locale's thousands separator and digits.
func CountInLanguage(n int64, lang string) string {
	return message.NewPrinter(language.Make(lang)).Sprint(number.Decimal(n))
}

// CountUint64InLanguage renders an unsigned counter with locale grouping.
func CountUint64InLanguage(n uint64, lang string) string {
	return message.NewPrinter(language.Make(lang)).Sprint(number.Decimal(n))
}

// NumberInLanguage formats a decimal number with the locale's digits and separators.
func NumberInLanguage(n float64, lang string) string {
	return message.NewPrinter(language.Make(lang)).Sprint(number.Decimal(n))
}

// YearInLanguage localizes the digits of a calendar year without grouping them.
func YearInLanguage(year int, lang string) string {
	return localizeDigits(strconv.Itoa(year), lang)
}

// Timestamp renders t in the display layout required by AI.md.
func Timestamp(t time.Time) string {
	return t.Format(TimestampLayout)
}

// Uptime renders the elapsed time since start, used by the health endpoint.
func Uptime(start time.Time) string {
	return Duration(time.Since(start))
}

// CompactUptime renders elapsed time for machine-readable health responses.
// Seconds appear only under one minute; longer durations omit smaller units.
func CompactUptime(start time.Time) string {
	seconds := int64(time.Since(start) / time.Second)
	if seconds < 60 {
		return strconv.FormatInt(seconds, 10) + "s"
	}
	minutes := seconds / 60
	if minutes < 60 {
		return strconv.FormatInt(minutes, 10) + "m"
	}
	hours := minutes / 60
	if hours < 24 {
		result := strconv.FormatInt(hours, 10) + "h"
		if remainder := minutes % 60; remainder > 0 {
			result += " " + strconv.FormatInt(remainder, 10) + "m"
		}
		return result
	}
	days := hours / 24
	result := strconv.FormatInt(days, 10) + "d"
	if remainder := hours % 24; remainder > 0 {
		result += " " + strconv.FormatInt(remainder, 10) + "h"
	}
	if remainder := minutes % 60; remainder > 0 {
		result += " " + strconv.FormatInt(remainder, 10) + "m"
	}
	return result
}
