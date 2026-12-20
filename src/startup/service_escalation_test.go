package startup

import (
	"errors"
	"reflect"
	"testing"

	service "github.com/webappsgo/redxt/src/svcmgr"
)

type escalationPathLookup struct{ available map[string]bool }

func (l escalationPathLookup) LookPath(name string) (string, error) {
	if l.available[name] {
		return "/usr/bin/" + name, nil
	}
	return "", errors.New("not found")
}

func TestTryServiceEscalationUsesDetectedMethodsThenSu(t *testing.T) {
	methods := []service.Method{service.MethodSudo, service.MethodDoas}
	var calls [][]string
	ok := tryServiceEscalation(methods, "/usr/local/bin/redxt", []string{"--service", "--install"}, escalationPathLookup{map[string]bool{"su": true}}, func(command []string) error {
		calls = append(calls, command)
		return errors.New("escalation rejected")
	})
	if ok {
		t.Fatal("tryServiceEscalation succeeded after every method failed")
	}
	want := [][]string{
		{"sudo", "/usr/local/bin/redxt", "--service", "--install"},
		{"doas", "/usr/local/bin/redxt", "--service", "--install"},
		{"su", "-c", "'/usr/local/bin/redxt' '--service' '--install'"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("commands = %#v, want %#v", calls, want)
	}
}

func TestTryServiceEscalationDoesNotUseSuWithoutDetectedMethod(t *testing.T) {
	called := false
	if tryServiceEscalation(nil, "/usr/local/bin/redxt", nil, escalationPathLookup{map[string]bool{"su": true}}, func([]string) error {
		called = true
		return nil
	}) {
		t.Fatal("tryServiceEscalation succeeded without a detected method")
	}
	if called {
		t.Fatal("su was attempted without a detected method and accepted prompt")
	}
}

func TestResolveCLILanguage(t *testing.T) {
	cases := map[string]string{
		"fr_FR.UTF-8": "fr",
		"zh-CN":       "zh",
		"C.UTF-8":     "en",
		"":            "en",
		"pt_BR":       "en",
	}
	for locale, want := range cases {
		if got := resolveCLILanguage(locale); got != want {
			t.Errorf("resolveCLILanguage(%q) = %q, want %q", locale, got, want)
		}
	}
}

func TestCLILanguageUsesLocaleEnvironmentPrecedence(t *testing.T) {
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	t.Setenv("LANGUAGE", "fr:it")
	t.Setenv("LC_MESSAGES", "es_ES")
	t.Setenv("LANG", "ja_JP.UTF-8")
	if got := cliLanguage(); got != "de" {
		t.Fatalf("cliLanguage() = %q, want de from LC_ALL", got)
	}
	t.Setenv("LC_ALL", "")
	if got := cliLanguage(); got != "fr" {
		t.Fatalf("cliLanguage() = %q, want fr from LANGUAGE", got)
	}
}
