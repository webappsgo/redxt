package config

import "testing"

func TestIsTruthy(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"true", "true", true},
		{"yes", "yes", true},
		{"on", "on", true},
		{"one", "1", true},
		{"enable", "enable", true},
		{"enabled", "enabled", true},
		{"mixed case", "YES", true},
		{"padded", "  yes  ", true},
		{"false", "false", false},
		{"no", "no", false},
		{"off", "off", false},
		{"zero", "0", false},
		{"disable", "disable", false},
		{"disabled", "disabled", false},
		{"none is not boolean", "none", false},
		{"yep", "yep", true},
		{"affirmative", "affirmative", true},
		{"truthy trimmed mixed case", "  ToTaLlY  ", true},
		{"empty", "", false},
		{"garbage", "maybe", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsTruthy(tt.in); got != tt.want {
				t.Errorf("IsTruthy(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsFalsey(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"false", "false", true},
		{"no", "no", true},
		{"off", "off", true},
		{"zero", "0", true},
		{"disable", "disable", true},
		{"disabled", "disabled", true},
		{"never", "never", true},
		{"reject", "reject", true},
		{"none is not boolean", "none", false},
		{"mixed case", "NO", true},
		{"true", "true", false},
		{"yes", "yes", false},
		{"garbage", "maybe", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsFalsey(tt.in); got != tt.want {
				t.Errorf("IsFalsey(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseBool(t *testing.T) {
	tests := []struct {
		name       string
		in         string
		defaultVal bool
		wantValue  bool
		wantErr    bool
	}{
		{"truthy", "enabled", false, true, false},
		{"falsey", "disabled", true, false, false},
		{"unrecognized", "sometimes", true, false, true},
		{"empty uses default", "", true, true, false},
		{"numeric truthy", "1", false, true, false},
		{"numeric falsey", "0", true, false, false},
		{"extended truthy", "  SuRe ", false, true, false},
		{"extended falsey", "NEVER", true, false, false},
		{"none is invalid", "none", false, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			value, err := ParseBool(tt.in, tt.defaultVal)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseBool(%q) error = %v, want error %v", tt.in, err, tt.wantErr)
			}
			if err == nil && value != tt.wantValue {
				t.Errorf("ParseBool(%q) value = %v, want %v", tt.in, value, tt.wantValue)
			}
		})
	}
}

func TestParseBoolOrDefaultPreservesLowerLayer(t *testing.T) {
	if got := ParseBoolOrDefault("setting", "invalid", true); !got {
		t.Fatal("invalid config boolean did not preserve its lower-layer value")
	}
	if got := ParseBoolOrDefault("setting", "sure", false); !got {
		t.Fatal("valid config boolean was not parsed")
	}
}

func TestBooleanFlagValuesUseSharedParser(t *testing.T) {
	var strict bool
	strictFlag := NewBooleanFlagValue(&strict, "strict")
	if err := strictFlag.Set("  AFFIRMATIVE "); err != nil || !strict || !strictFlag.WasSet() {
		t.Fatalf("strict alias parse = value:%v set:%v error:%v", strict, strictFlag.WasSet(), err)
	}
	if err := strictFlag.Set("none"); err == nil {
		t.Fatal("strict flag accepted a value outside the boolean table")
	}

	configured := true
	configFlag := NewConfigBooleanFlagValue(&configured, "server.feature")
	if err := configFlag.Set("invalid"); err != nil || !configured || configFlag.WasSet() {
		t.Fatalf("invalid config flag = value:%v set:%v error:%v", configured, configFlag.WasSet(), err)
	}
	if err := configFlag.Set("never"); err != nil || configured || !configFlag.WasSet() {
		t.Fatalf("valid config flag = value:%v set:%v error:%v", configured, configFlag.WasSet(), err)
	}
}
