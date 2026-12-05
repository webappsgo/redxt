// Package color implements AI.md PART 8 "NO_COLOR Support" and the PART 11
// emoji fallback table. Resolution priority is: CLI flag, config value,
// NO_COLOR environment variable, then TTY and TERM auto-detection.
package color

import (
	"fmt"
	"os"
	"strings"

	"github.com/webappsgo/redxt/src/common/display"
)

// ANSI SGR codes used by the color wrappers.
const (
	// CodeRed is the ANSI code for red foreground text.
	CodeRed = "31"
	// CodeGreen is the ANSI code for green foreground text.
	CodeGreen = "32"
	// CodeYellow is the ANSI code for yellow foreground text.
	CodeYellow = "33"
	// CodeBlue is the ANSI code for blue foreground text.
	CodeBlue = "34"
	// CodeMagenta is the ANSI code for magenta foreground text.
	CodeMagenta = "35"
	// CodeCyan is the ANSI code for cyan foreground text.
	CodeCyan = "36"
	// CodeGray is the ANSI code for bright black (gray) foreground text.
	CodeGray = "90"
	// CodeBold is the ANSI code for bold text.
	CodeBold = "1"
	// CodeReset is the ANSI code that clears all attributes.
	CodeReset = "0"
)

// ColorEnabled resolves whether ANSI colors should be emitted. A non-nil
// forceColor is the resolved CLI flag or config value and wins over
// everything else; otherwise NO_COLOR, then auto-detection, decide.
func ColorEnabled(forceColor *bool) bool {
	return ColorEnabledWithConfig(forceColor, nil)
}

// ColorEnabledWithConfig resolves CLI and configured color preferences while
// always keeping ANSI output disabled when stdout is not a TTY.
func ColorEnabledWithConfig(forceColor, configured *bool) bool {
	env := display.DetectDisplayEnv()
	return resolveColor(forceColor, configured, env.IsTerminal, env.TerminalType, os.Getenv("NO_COLOR"))
}

// EmojiEnabled resolves whether emojis should be emitted. A non-nil
// forceEmoji is the `output.emoji` config override, which keeps emojis on
// even when NO_COLOR is set; otherwise the color rules apply unchanged.
func EmojiEnabled(forceEmoji *bool) bool {
	env := display.DetectDisplayEnv()
	return resolveEmoji(forceEmoji, env.IsTerminal, env.TerminalType, os.Getenv("NO_COLOR"))
}

func resolveColor(forceCLI, configured *bool, stdoutTTY bool, term, noColor string) bool {
	if !stdoutTTY || noColor != "" {
		return false
	}
	if forceCLI != nil {
		return *forceCLI
	}
	if term == "dumb" {
		return false
	}
	if configured != nil {
		return *configured
	}
	return true
}

func resolveEmoji(configured *bool, stdoutTTY bool, term, noColor string) bool {
	if !stdoutTTY || term == "dumb" || noColor != "" {
		return false
	}
	if configured != nil {
		return *configured
	}
	return true
}

// ParseOutputColor returns the explicit boolean preference in an output.color
// setting. Auto and an unset value leave terminal detection in control.
func ParseOutputColor(value string) (*bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "auto":
		return nil, nil
	}
	enabled, ok := parseBoolean(value)
	if !ok {
		return nil, fmt.Errorf("invalid output.color %q (want auto or a truthy/falsey value)", value)
	}
	return &enabled, nil
}

// ParseColorFlag maps a --color {auto|on|off} flag value to an override
// pointer. "auto" and the empty value yield nil, meaning "decide later".
func ParseColorFlag(v string) (*bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "auto":
		return nil, nil
	}
	enabled, ok := parseBoolean(v)
	if !ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "always":
			enabled, ok = true, true
		case "never":
			enabled, ok = false, true
		}
	}
	if !ok {
		return nil, fmt.Errorf("invalid --color value %q (want auto, on, off, or another truthy/falsey value)", v)
	}
	return &enabled, nil
}

func parseBoolean(value string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "yes", "on", "1", "enable", "enabled":
		return true, true
	case "false", "no", "off", "0", "disable", "disabled", "none":
		return false, true
	default:
		return false, false
	}
}

// StatusOK returns the success prefix, falling back to plain text when emojis are off.
func StatusOK(emoji bool) string {
	if emoji {
		return "✅"
	}
	return "[OK]"
}

// StatusError returns the error prefix, falling back to plain text when emojis are off.
func StatusError(emoji bool) string {
	if emoji {
		return "❌"
	}
	return "[ERROR]"
}

// StatusWarn returns the warning prefix, falling back to plain text when emojis are off.
func StatusWarn(emoji bool) string {
	if emoji {
		return "⚠️"
	}
	return "[WARN]"
}

// StatusInfo returns the informational prefix, falling back to plain text when emojis are off.
func StatusInfo(emoji bool) string {
	if emoji {
		return "ℹ️"
	}
	return "[INFO]"
}

// StatusLabel styles a health status and appends its plain-text emoji fallback
// label when emojis are enabled.
func StatusLabel(status string, colorEnabled, emojiEnabled bool) string {
	label := strings.ToLower(strings.TrimSpace(status))
	code := CodeRed
	icon := StatusError(emojiEnabled)
	switch label {
	case "healthy", "restart_required":
		code = CodeGreen
		icon = StatusOK(emojiEnabled)
	case "degraded", "starting":
		code = CodeYellow
		icon = StatusWarn(emojiEnabled)
	}
	styled := Colorize(colorEnabled, code, status)
	if emojiEnabled {
		return icon + " " + styled
	}
	return styled
}

// Colorize wraps s in an ANSI SGR sequence when enabled, otherwise returns s unchanged.
func Colorize(enabled bool, code, s string) string {
	if !enabled {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[" + CodeReset + "m"
}

// Red renders s in red when enabled.
func Red(enabled bool, s string) string {
	return Colorize(enabled, CodeRed, s)
}

// Green renders s in green when enabled.
func Green(enabled bool, s string) string {
	return Colorize(enabled, CodeGreen, s)
}

// Yellow renders s in yellow when enabled.
func Yellow(enabled bool, s string) string {
	return Colorize(enabled, CodeYellow, s)
}

// Blue renders s in blue when enabled.
func Blue(enabled bool, s string) string {
	return Colorize(enabled, CodeBlue, s)
}

// Cyan renders s in cyan when enabled.
func Cyan(enabled bool, s string) string {
	return Colorize(enabled, CodeCyan, s)
}

// Magenta renders s in magenta when enabled.
func Magenta(enabled bool, s string) string {
	return Colorize(enabled, CodeMagenta, s)
}

// Gray renders s in gray when enabled.
func Gray(enabled bool, s string) string {
	return Colorize(enabled, CodeGray, s)
}

// Bold renders s in bold and takes no enabled flag: NO_COLOR disables colors
// and emojis but never bold, underline or italic text styling (AI.md PART 8).
func Bold(s string) string {
	return "\x1b[" + CodeBold + "m" + s + "\x1b[" + CodeReset + "m"
}
