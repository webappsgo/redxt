package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/serverresolve"
	"github.com/webappsgo/redxt/src/paths"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

type setupResult struct {
	server string
	token  string
}

func inlineSetupWizard(in io.Reader, out, errOut io.Writer, configPath, defaultConfigPath string, namedProfile bool, current *Config, lang string) (setupResult, error) {
	reader := bufio.NewReaderSize(in, 1)
	if _, err := fmt.Fprintln(out, i18n.Translate(lang, "client_setup.intro")); err != nil {
		return setupResult{}, err
	}
	if _, err := fmt.Fprint(out, i18n.Translate(lang, "client_setup.server_url_prompt")); err != nil {
		return setupResult{}, err
	}
	server, err := readSetupLine(reader)
	if err != nil || strings.TrimSpace(server) == "" {
		return setupResult{}, errors.New(i18n.Translate(lang, "client_setup.server_url_required"))
	}
	server = strings.TrimSpace(server)
	token, err := readSetupToken(in, reader, out, lang)
	if err != nil {
		return setupResult{}, err
	}
	save, err := askSetupYesNo(reader, out, i18n.Translate(lang, "client_setup.save_config_prompt"), true, lang)
	if err != nil {
		return setupResult{}, err
	}
	setDefault := false
	if namedProfile {
		setDefault, err = askSetupYesNo(reader, out, i18n.Translate(lang, "client_setup.default_server_prompt"), false, lang)
		if err != nil {
			return setupResult{}, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	base, discovery, err := serverresolve.Discover(ctx, server, paths.ProjectName(), nil)
	if err != nil {
		cancel()
		return setupResult{}, setupLocalizedWrappedError(lang, "client_setup.connection_failed", err)
	}
	if token != "" {
		if err := checkSetupToken(ctx, base, discovery.APIVersion, token, lang); err != nil {
			cancel()
			return setupResult{}, err
		}
	}
	cancel()
	if save {
		if err := saveWizardConfig(configPath, base, token, current); err != nil {
			return setupResult{}, setupLocalizedWrappedError(lang, "client_setup.save_config_failed", err)
		}
		if setDefault && defaultConfigPath != configPath {
			if err := saveWizardConfig(defaultConfigPath, base, token, current); err != nil {
				return setupResult{}, setupLocalizedWrappedError(lang, "client_setup.save_default_failed", err)
			}
		}
	}
	_, _ = fmt.Fprintln(out, i18n.TranslateFormat(lang, "client_setup.connected", map[string]string{"name": discovery.Name, "version": discovery.Version}))
	return setupResult{server: base, token: token}, nil
}

func readSetupToken(in io.Reader, reader *bufio.Reader, out io.Writer, lang string) (string, error) {
	if _, err := fmt.Fprint(out, i18n.Translate(lang, "client_setup.api_token_prompt")); err != nil {
		return "", err
	}
	if file, ok := in.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		token, err := term.ReadPassword(int(file.Fd()))
		_, _ = fmt.Fprintln(out)
		return string(token), err
	}
	return readSetupLine(reader)
}

func readSetupLine(reader *bufio.Reader) (string, error) {
	value, err := reader.ReadString('\n')
	if err != nil && len(value) == 0 {
		return "", err
	}
	return strings.TrimRight(value, "\r\n"), nil
}

func askSetupYesNo(reader *bufio.Reader, out io.Writer, prompt string, defaultYes bool, lang string) (bool, error) {
	if _, err := fmt.Fprint(out, prompt); err != nil {
		return false, err
	}
	answer, err := readSetupLine(reader)
	if err != nil && len(answer) == 0 {
		return false, err
	}
	answer = strings.TrimSpace(strings.ToLower(answer))
	if answer == "" {
		return defaultYes, nil
	}
	return isSetupAffirmative(answer, lang), nil
}

func isSetupAffirmative(answer, lang string) bool {
	answer = strings.TrimSpace(strings.ToLower(answer))
	if answer == "y" || answer == "yes" {
		return true
	}
	localized := map[string][]string{
		"ar": {"نعم"},
		"de": {"j", "ja"},
		"es": {"s", "si", "sí"},
		"fr": {"o", "oui"},
		"it": {"s", "si", "sì"},
		"ja": {"はい"},
		"zh": {"是"},
	}
	for _, affirmative := range localized[lang] {
		if answer == affirmative {
			return true
		}
	}
	return false
}

func setupLocalizedWrappedError(lang, key string, cause error) error {
	message := i18n.Translate(lang, key)
	parts := strings.SplitN(message, "{error}", 2)
	if len(parts) != 2 {
		return errors.New(message)
	}
	return fmt.Errorf("%s%w%s", parts[0], cause, parts[1])
}

func checkSetupToken(ctx context.Context, base, apiVersion, token, lang string) error {
	if apiVersion == "" || strings.ContainsAny(apiVersion, "/\\?#") {
		return errors.New(i18n.Translate(lang, "client_setup.invalid_api_version"))
	}
	client := NewHTTPClient(base, token)
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Kind  string `json:"kind"`
			Scope string `json:"scope"`
		} `json:"data"`
	}
	response, err := client.GetContext(ctx, "/api/"+apiVersion+"/server/auth/check", &envelope)
	if err != nil || response == nil || response.StatusCode != http.StatusOK || !envelope.OK {
		return errors.New(i18n.Translate(lang, "client_setup.token_rejected"))
	}
	return nil
}

func saveWizardConfig(path, server, token string, current *Config) error {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	cfg.Server.URL = server
	if token != "" {
		cfg.Auth.Token = token
	} else if current != nil && cfg.Auth.Token == "" {
		cfg.Auth.Token = current.Auth.Token
	}
	return SaveConfig(path, cfg)
}
