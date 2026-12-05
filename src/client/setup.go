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

	"github.com/webappsgo/redxt/src/common/serverresolve"
	"github.com/webappsgo/redxt/src/paths"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

type setupResult struct {
	server string
	token  string
}

func inlineSetupWizard(in io.Reader, out, errOut io.Writer, configPath, defaultConfigPath string, namedProfile bool, current *Config) (setupResult, error) {
	reader := bufio.NewReaderSize(in, 1)
	if _, err := fmt.Fprintln(out, "No redxt server is configured. Set up a connection."); err != nil {
		return setupResult{}, err
	}
	if _, err := fmt.Fprint(out, "Server URL: "); err != nil {
		return setupResult{}, err
	}
	server, err := readSetupLine(reader)
	if err != nil || strings.TrimSpace(server) == "" {
		return setupResult{}, errors.New("a server URL is required")
	}
	server = strings.TrimSpace(server)
	token, err := readSetupToken(in, reader, out)
	if err != nil {
		return setupResult{}, err
	}
	save, err := askSetupYesNo(reader, out, "Save to configuration [Y/n]: ", true)
	if err != nil {
		return setupResult{}, err
	}
	setDefault := false
	if namedProfile {
		setDefault, err = askSetupYesNo(reader, out, "Set as default server [y/N]: ", false)
		if err != nil {
			return setupResult{}, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	base, discovery, err := serverresolve.Discover(ctx, server, paths.ProjectName(), nil)
	if err != nil {
		cancel()
		return setupResult{}, fmt.Errorf("server connection failed: %w", err)
	}
	if token != "" {
		if err := checkSetupToken(ctx, base, discovery.APIVersion, token); err != nil {
			cancel()
			return setupResult{}, err
		}
	}
	cancel()
	if save {
		if err := saveWizardConfig(configPath, base, token, current); err != nil {
			return setupResult{}, fmt.Errorf("save CLI configuration: %w", err)
		}
		if setDefault && defaultConfigPath != configPath {
			if err := saveWizardConfig(defaultConfigPath, base, token, current); err != nil {
				return setupResult{}, fmt.Errorf("save default CLI configuration: %w", err)
			}
		}
	}
	_, _ = fmt.Fprintf(out, "Connected to %s %s\n", discovery.Name, discovery.Version)
	return setupResult{server: base, token: token}, nil
}

func readSetupToken(in io.Reader, reader *bufio.Reader, out io.Writer) (string, error) {
	if _, err := fmt.Fprint(out, "API token (optional): "); err != nil {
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

func askSetupYesNo(reader *bufio.Reader, out io.Writer, prompt string, defaultYes bool) (bool, error) {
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
	return answer == "y" || answer == "yes", nil
}

func checkSetupToken(ctx context.Context, base, apiVersion, token string) error {
	if apiVersion == "" || strings.ContainsAny(apiVersion, "/\\?#") {
		return errors.New("server returned an invalid API version")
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
		return errors.New("the supplied API token was rejected")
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
