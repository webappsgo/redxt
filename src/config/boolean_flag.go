package config

import (
	"fmt"
	"strconv"
	"strings"
)

// BooleanFlagValue adapts the shared boolean parser to Go's flag package.
type BooleanFlagValue struct {
	target        *bool
	name          string
	configuration bool
	wasSet        bool
}

// NewBooleanFlagValue creates a strict boolean flag value for command input.
func NewBooleanFlagValue(target *bool, name string) *BooleanFlagValue {
	return &BooleanFlagValue{target: target, name: name}
}

// NewConfigBooleanFlagValue creates a flag value that ignores invalid
// configuration input and leaves the lower-priority source effective.
func NewConfigBooleanFlagValue(target *bool, name string) *BooleanFlagValue {
	return &BooleanFlagValue{target: target, name: name, configuration: true}
}

// Set parses the supplied flag value through the shared boolean contract.
func (v *BooleanFlagValue) Set(raw string) error {
	if v == nil {
		return fmt.Errorf("config: boolean flag has no target")
	}
	if v.target == nil {
		return fmt.Errorf("config: boolean flag %q has no target", v.name)
	}
	if v.configuration && strings.TrimSpace(raw) == "" {
		return nil
	}
	parsed, err := ParseBool(raw, *v.target)
	if err != nil {
		if v.configuration {
			*v.target = ParseBoolOrDefault(v.name, raw, *v.target)
			return nil
		}
		return fmt.Errorf("invalid boolean value for --%s: %w", v.name, err)
	}
	if v.configuration {
		parsed = ParseBoolOrDefault(v.name, raw, *v.target)
	}
	*v.target = parsed
	v.wasSet = true
	return nil
}

// String returns the current value in the conventional Go flag format.
func (v *BooleanFlagValue) String() string {
	if v == nil || v.target == nil {
		return "false"
	}
	return strconv.FormatBool(*v.target)
}

// IsBoolFlag preserves the standard --flag shorthand while allowing aliases.
func (*BooleanFlagValue) IsBoolFlag() bool { return true }

// WasSet reports whether this flag supplied a valid explicit value.
func (v *BooleanFlagValue) WasSet() bool { return v != nil && v.wasSet }
