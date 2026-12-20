package mode

import "testing"

func TestResolveDebugEnvironmentUsesSharedBooleanAndLowerMode(t *testing.T) {
	t.Setenv("DEBUG", "affirmative")
	if state := Resolve("production", nil); !state.Debug {
		t.Fatal("extended truthy DEBUG value was ignored")
	}
	t.Setenv("DEBUG", "invalid")
	if state := Resolve("debug", nil); !state.Debug {
		t.Fatal("invalid DEBUG value did not fall through to the debug-mode default")
	}
	if state := Resolve("production", nil); state.Debug {
		t.Fatal("invalid DEBUG value enabled debugging outside debug mode")
	}
}

func TestGetAppModeString(t *testing.T) {
	tests := []struct {
		name  string
		mode  Mode
		debug bool
		want  string
	}{
		{name: "production", mode: Production, want: "production"},
		{name: "production debugging", mode: Production, debug: true, want: "production [debugging]"},
		{name: "development", mode: Development, want: "development"},
		{name: "development debugging", mode: Development, debug: true, want: "development [debugging]"},
		{name: "debug", mode: Debug, want: "debug"},
		{name: "debugging debug mode", mode: Debug, debug: true, want: "debug [debugging]"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			state := State{Mode: test.mode, Debug: test.debug}
			if got := state.GetAppModeString(); got != test.want {
				t.Errorf("GetAppModeString() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestModeIcon(t *testing.T) {
	tests := []struct {
		mode Mode
		want string
	}{
		{mode: Production, want: "🔒"},
		{mode: Development, want: "🔧"},
		{mode: Debug, want: "🐛"},
	}
	for _, test := range tests {
		if got := (State{Mode: test.mode}).Icon(); got != test.want {
			t.Errorf("Icon(%q) = %q, want %q", test.mode, got, test.want)
		}
	}
}
