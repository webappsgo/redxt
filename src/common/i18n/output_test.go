package i18n

import "testing"

func TestResolveOutputLanguage(t *testing.T) {
	tests := []struct {
		name       string
		flag       string
		configured string
		lcAll      string
		lang       string
		want       string
	}{
		{name: "flag wins", flag: "fr", configured: "de", lcAll: "it_IT.UTF-8", lang: "es_ES.UTF-8", want: "fr"},
		{name: "config wins over environment", configured: "de", lcAll: "it_IT.UTF-8", lang: "es_ES.UTF-8", want: "de"},
		{name: "LC_ALL regional tag", lcAll: "es_MX.UTF-8", lang: "fr_FR.UTF-8", want: "es"},
		{name: "LANG regional tag", lang: "ja_JP.UTF-8", want: "ja"},
		{name: "auto uses environment", flag: "auto", configured: "auto", lang: "zh_CN.UTF-8", want: "zh"},
		{name: "unsupported flag falls back to English", flag: "xx", configured: "fr", lang: "es", want: "en"},
		{name: "unsupported configured value falls back to English", configured: "xx", lang: "es", want: "en"},
		{name: "default", want: "en"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("LC_ALL", test.lcAll)
			t.Setenv("LANG", test.lang)
			if got := ResolveOutputLanguage(test.flag, test.configured); got != test.want {
				t.Fatalf("ResolveOutputLanguage(%q, %q) = %q, want %q", test.flag, test.configured, got, test.want)
			}
		})
	}
}
