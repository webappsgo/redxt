package config

import (
	"fmt"
	"log/slog"
	"strings"
)

// truthyValues and falsyValues implement the PART 5 "Boolean Handling"
// table shared by the server, redxt-cli, and redxt-agent: every flag,
// environment variable, and config file value that accepts a boolean
// goes through this table instead of strconv.ParseBool, so "yes"/"on"/
// "enabled" and their opposites are always understood.
var (
	truthyValues = map[string]bool{
		"true": true, "yes": true, "on": true, "1": true,
		"enable": true, "enabled": true,
		"yep": true, "yup": true, "yeah": true, "affirmative": true,
		"aye": true, "si": true, "oui": true, "da": true, "hai": true,
		"totally": true, "sure": true, "ok": true, "accept": true,
		"allow": true, "grant": true, "y": true, "t": true,
	}
	falsyValues = map[string]bool{
		"false": true, "no": true, "off": true, "0": true,
		"disable": true, "disabled": true,
		"nope": true, "nah": true, "nay": true, "negative": true,
		"nein": true, "non": true, "niet": true, "iie": true, "lie": true,
		"noway": true, "never": true, "deny": true, "reject": true,
		"block": true, "revoke": true, "n": true, "f": true,
	}
)

// IsTruthy reports whether s is one of the recognized truthy spellings,
// case-insensitively and ignoring surrounding whitespace.
func IsTruthy(s string) bool {
	return truthyValues[strings.ToLower(strings.TrimSpace(s))]
}

// IsFalsy reports whether s is one of the recognized falsey spellings,
// case-insensitively and ignoring surrounding whitespace.
func IsFalsy(s string) bool {
	return falsyValues[strings.ToLower(strings.TrimSpace(s))]
}

// IsFalsey is a compatibility alias for IsFalsy.
func IsFalsey(s string) bool {
	return IsFalsy(s)
}

// ParseBool resolves s against the truthy/falsey table. Empty input returns
// defaultValue; any other unrecognized value returns an error.
func ParseBool(s string, defaultValue bool) (bool, error) {
	trimmed := strings.ToLower(strings.TrimSpace(s))
	if trimmed == "" {
		return defaultValue, nil
	}
	if truthyValues[trimmed] {
		return true, nil
	}
	if falsyValues[trimmed] {
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean value: %q", trimmed)
}

// ParseBoolOrDefault parses configuration input without failing startup.
// Invalid values warn and preserve the value from the next lower layer.
func ParseBoolOrDefault(name, s string, defaultValue bool) bool {
	value, err := ParseBool(s, defaultValue)
	if err != nil {
		slog.Warn("invalid boolean, ignoring this layer", "setting", name, "value", s, "default", defaultValue)
		return defaultValue
	}
	return value
}
