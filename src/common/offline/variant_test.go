package offline

import "testing"

func TestVariantUsesOnlyNormalizedRenderingPreferences(t *testing.T) {
	tests := []struct {
		name                                    string
		theme                                   string
		language                                string
		essential, preferences, analytics, ccpa bool
		want                                    string
	}{
		{name: "defaults", theme: "", language: "", want: "auto.en.e0p0a0c0"},
		{name: "all choices", theme: "light", language: "JA", essential: true, preferences: true, analytics: true, ccpa: true, want: "light.ja.e1p1a1c1"},
		{name: "unknown theme", theme: "invalid", language: "fr", want: "auto.fr.e0p0a0c0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Variant(tc.theme, tc.language, tc.essential, tc.preferences, tc.analytics, tc.ccpa); got != tc.want {
				t.Fatalf("Variant() = %q, want %q", got, tc.want)
			}
		})
	}
}
