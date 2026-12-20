package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/webappsgo/redxt/src/common/banner"
	outputcolor "github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/display"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/theme"
	"github.com/webappsgo/redxt/src/common/version"
)

const (
	tuiViewMenu = iota
	tuiViewHelp
	tuiViewHealth
)

type tuiHealthMsg struct {
	output string
	err    string
	code   int
}

type tuiTickMsg struct{}

type tuiModel struct {
	client          *HTTPClient
	forceColor      *bool
	configuredColor *bool
	configuredEmoji *bool
	width           int
	height          int
	selected        int
	view            int
	loading         bool
	spinner         int
	input           string
	healthOutput    string
	healthError     string
	statusCode      int
	useUnicode      bool
	useMouse        bool
	styles          tuiStyles
}

type tuiStyles struct {
	title    lipgloss.Style
	muted    lipgloss.Style
	selected lipgloss.Style
	border   lipgloss.Style
	success  lipgloss.Style
	error    lipgloss.Style
}

// RunTUI launches the keyboard-driven terminal client when no arguments are
// supplied in an interactive terminal.
func RunTUI(client *HTTPClient, in io.Reader, out, errOut io.Writer) int {
	return RunTUIWithOutputPolicy(client, in, out, errOut, nil, nil, nil)
}

// RunTUIWithOutputPolicy applies the configured color and emoji preferences to
// the interactive client while keeping machine output outside the TUI.
func RunTUIWithOutputPolicy(client *HTTPClient, in io.Reader, out, errOut io.Writer, forceColor, configuredColor, configuredEmoji *bool) int {
	return RunTUIWithConfig(client, in, out, errOut, forceColor, configuredColor, configuredEmoji, DefaultConfig().TUI)
}

func RunTUIWithConfig(client *HTTPClient, in io.Reader, out, errOut io.Writer, forceColor, configuredColor, configuredEmoji *bool, config TUIConfig) int {
	banner.Print(clientStartupBanner(client, forceColor, configuredColor, configuredEmoji, out))
	environment := display.DetectDisplayEnv()
	if !environment.IsTerminal {
		return runTUILineFallback(client, in, out, errOut, forceColor, configuredColor, configuredEmoji)
	}
	model := newTUIModel(client, forceColor, configuredColor, configuredEmoji, config)
	program := tea.NewProgram(model, tea.WithInput(in), tea.WithOutput(out))
	finalModel, err := program.Run()
	if err != nil {
		message := i18n.TranslateFormat(client.Language, "cli.tui_interactive_error", map[string]string{"error": err.Error()})
		_, _ = fmt.Fprintf(errOut, "%s: %s\n", i18n.Translate(client.Language, "common.error"), message)
		return 1
	}
	if result, ok := finalModel.(tuiModel); ok && result.statusCode != 0 {
		return result.statusCode
	}
	return 0
}

func runTUILineFallback(client *HTTPClient, in io.Reader, out, errOut io.Writer, forceColor, configuredColor, configuredEmoji *bool) int {
	scanner := bufio.NewScanner(in)
	for {
		_, _ = fmt.Fprintln(out, "\n"+i18n.Translate(client.Language, "cli.tui_interactive_mode"))
		_, _ = fmt.Fprintln(out, "  "+i18n.Translate(client.Language, "cli.tui_health_choice"))
		_, _ = fmt.Fprintln(out, "  "+i18n.Translate(client.Language, "cli.tui_quit_choice"))
		_, _ = fmt.Fprint(out, "> ")
		if !scanner.Scan() {
			_, _ = fmt.Fprintln(out)
			return 0
		}
		switch strings.TrimSpace(scanner.Text()) {
		case "1", "health":
			RunHealthWithOutputPolicy(client, out, errOut, "table", forceColor, configuredColor, configuredEmoji)
		case "2", "quit", "exit", "q":
			return 0
		case "":
		default:
			message := i18n.Translate(client.Language, "cli.tui_unknown_choice")
			_, _ = fmt.Fprintf(errOut, "%s: %s\n", i18n.Translate(client.Language, "common.error"), message)
		}
	}
}

func newTUIModel(client *HTTPClient, forceColor, configuredColor, configuredEmoji *bool, config TUIConfig) tuiModel {
	useColor := outputcolor.ColorEnabledWithConfig(forceColor, configuredColor)
	environment := display.DetectDisplayEnv()
	useUnicode := config.Unicode && environment.IsTerminal && !environment.IsDumbTerminal() && os.Getenv("NO_COLOR") == ""
	useMouse := config.Mouse && environment.IsTerminal && !environment.IsDumbTerminal()
	themeMode := theme.ModeDark
	switch config.Theme {
	case "light":
		themeMode = theme.ModeLight
	case "system":
		themeMode = theme.ModeAuto
	}
	palette := theme.GetTerminalPalette(themeMode)
	styles := tuiStyles{}
	if useColor {
		styles.title = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Primary)).Bold(true)
		styles.muted = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Muted))
		styles.selected = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Foreground)).Background(lipgloss.Color(palette.Primary)).Bold(true)
		styles.border = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Border))
		styles.success = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Success))
		styles.error = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Error))
	}
	return tuiModel{
		client:          client,
		forceColor:      forceColor,
		configuredColor: configuredColor,
		configuredEmoji: configuredEmoji,
		width:           80,
		height:          24,
		styles:          styles,
		useUnicode:      useUnicode,
		useMouse:        useMouse,
	}
}

func (m tuiModel) Init() tea.Cmd { return nil }

func (m tuiModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		m.width = max(msg.Width, 1)
		m.height = max(msg.Height, 1)
	case tuiTickMsg:
		if m.loading {
			m.spinner = (m.spinner + 1) % 4
			return m, tuiTick()
		}
	case tuiHealthMsg:
		m.loading = false
		m.view = tuiViewHealth
		m.healthOutput = strings.TrimSpace(msg.output)
		m.healthError = strings.TrimSpace(msg.err)
		m.statusCode = msg.code
	case tea.MouseClickMsg:
		if m.useMouse && msg.Button == tea.MouseLeft && m.view == tuiViewMenu && !m.loading {
			return m.selectAt(msg.X, msg.Y)
		}
	case tea.KeyPressMsg:
		return m.updateKey(msg.String())
	}
	return m, nil
}

func (m tuiModel) updateKey(key string) (tea.Model, tea.Cmd) {
	if m.loading {
		if key == "q" || key == "esc" || key == "escape" || key == "ctrl+c" {
			return m, tea.Quit
		}
		return m, nil
	}
	if key == "ctrl+c" || key == "q" || key == "esc" || key == "escape" {
		return m, tea.Quit
	}
	if key == "?" {
		if m.view == tuiViewHelp {
			m.view = tuiViewMenu
		} else {
			m.view = tuiViewHelp
		}
		m.input = ""
		return m, nil
	}
	if m.view != tuiViewMenu {
		if key == "backspace" || key == "left" || key == "enter" {
			m.view = tuiViewMenu
			m.input = ""
		}
		return m, nil
	}
	switch key {
	case "up", "k":
		m.selected = (m.selected + 1) % 2
		m.input = ""
	case "down", "j":
		m.selected = (m.selected + 1) % 2
		m.input = ""
	case "enter":
		choice := strings.TrimSpace(m.input)
		m.input = ""
		if choice == "quit" || choice == "exit" || choice == "2" {
			return m, tea.Quit
		}
		if choice == "" && m.selected == 1 {
			return m, tea.Quit
		}
		if choice == "health" || choice == "1" {
			return m.startHealth()
		}
		if choice != "" {
			m.healthError = i18n.Translate(m.client.Language, "cli.tui_invalid_choice")
		}
	case "1":
		return m.startHealth()
	case "2":
		return m, tea.Quit
	default:
		if len(key) == 1 && key[0] >= 32 && key[0] < 127 {
			m.input += strings.ToLower(key)
			m.input = strings.TrimSpace(m.input)
			if m.input == "q" {
				return m, tea.Quit
			}
		}
	}
	return m, nil
}

func (m tuiModel) startHealth() (tea.Model, tea.Cmd) {
	m.loading = true
	m.view = tuiViewHealth
	m.healthOutput = ""
	m.healthError = ""
	return m, tea.Batch(m.fetchHealth(), tuiTick())
}

func (m tuiModel) selectAt(x, y int) (tea.Model, tea.Cmd) {
	if x < 0 || x >= m.width {
		return m, nil
	}
	firstRow, secondRow := 5, 8
	if m.width < 60 || m.height < 12 {
		firstRow, secondRow = 4, 6
	}
	switch y {
	case firstRow, firstRow + 1:
		m.selected = 0
		return m.startHealth()
	case secondRow, secondRow + 1:
		m.selected = 1
		return m, tea.Quit
	default:
		return m, nil
	}
}

func (m tuiModel) fetchHealth() tea.Cmd {
	return func() tea.Msg {
		var output, errOutput bytes.Buffer
		code := RunHealthWithOutputPolicy(m.client, &output, &errOutput, "table", m.forceColor, m.configuredColor, m.configuredEmoji)
		return tuiHealthMsg{output: output.String(), err: errOutput.String(), code: code}
	}
}

func tuiTick() tea.Cmd {
	return tea.Tick(120*time.Millisecond, func(time.Time) tea.Msg { return tuiTickMsg{} })
}

func (m tuiModel) View() tea.View {
	view := tea.NewView(m.render())
	view.AltScreen = true
	if m.useMouse {
		view.MouseMode = tea.MouseModeCellMotion
	}
	return view
}

func (m tuiModel) render() string {
	width := min(max(m.width-4, 24), 96)
	compact := m.width < 60 || m.height < 12
	var b strings.Builder
	if compact {
		b.WriteString(m.styles.title.Render("redxt-cli"))
		if m.useUnicode {
			b.WriteString(" · ")
		} else {
			b.WriteString(" | ")
		}
		b.WriteString(m.styles.muted.Render(shortenURL(m.client.BaseURL, max(width-20, 8), m.client.Language)))
		b.WriteString("\n\n")
	} else {
		b.WriteString(m.styles.title.Render("redxt-cli"))
		b.WriteString("  ")
		b.WriteString(m.styles.muted.Render(version.Version()))
		b.WriteString("\n")
		b.WriteString(m.styles.muted.Render(i18n.TranslateFormat(m.client.Language, "cli.tui_connected_to", map[string]string{"server": shortenURL(m.client.BaseURL, width-16, m.client.Language)})))
		b.WriteString("\n\n")
	}

	switch m.view {
	case tuiViewHelp:
		b.WriteString(m.styles.title.Render(i18n.Translate(m.client.Language, "cli.tui_keyboard_help")))
		if m.useUnicode {
			b.WriteString("\n\n" + i18n.Translate(m.client.Language, "cli.tui_keyboard_help_unicode") + "\n")
		} else {
			b.WriteString("\n\n" + i18n.Translate(m.client.Language, "cli.tui_keyboard_help_ascii") + "\n")
		}
	case tuiViewHealth:
		b.WriteString(m.styles.title.Render(i18n.Translate(m.client.Language, "cli.tui_server_health")))
		b.WriteString("\n\n")
		if m.loading {
			frames := []string{"|", "/", "-", "\\"}
			progressKey := "cli.tui_checking_server_ascii"
			if m.useUnicode {
				progressKey = "cli.tui_checking_server_unicode"
			}
			progress := " " + i18n.Translate(m.client.Language, progressKey) + "\n"
			b.WriteString(frames[m.spinner%len(frames)] + progress)
		} else if m.healthOutput != "" {
			if m.statusCode == 0 {
				b.WriteString(m.styles.success.Render(m.healthOutput))
			} else {
				b.WriteString(m.healthOutput)
			}
			b.WriteString("\n")
			if m.healthError != "" {
				b.WriteString(m.styles.error.Render(m.healthError))
				b.WriteString("\n")
			}
		} else if m.healthError != "" {
			b.WriteString(m.styles.error.Render(m.healthError + "\n"))
		}
		b.WriteString("\n" + i18n.Translate(m.client.Language, "cli.tui_back_actions"))
	default:
		b.WriteString(m.styles.title.Render(i18n.Translate(m.client.Language, "cli.tui_actions")))
		b.WriteString("\n\n")
		items := []struct{ title, detail string }{
			{i18n.Translate(m.client.Language, "cli.tui_action_health"), i18n.Translate(m.client.Language, "cli.tui_action_health_detail")},
			{i18n.Translate(m.client.Language, "cli.tui_action_quit"), i18n.Translate(m.client.Language, "cli.tui_action_quit_detail")},
		}
		for i, item := range items {
			marker := "  "
			if i == m.selected {
				marker = "> "
			}
			line := marker + item.title
			if !compact {
				line += "\n   " + m.styles.muted.Render(item.detail)
			}
			if i == m.selected {
				line = m.styles.selected.Render(line)
			}
			b.WriteString(line)
			b.WriteString("\n\n")
		}
		if m.input != "" {
			b.WriteString(m.styles.muted.Render(i18n.TranslateFormat(m.client.Language, "cli.tui_typed_choice", map[string]string{"value": m.input})))
			b.WriteString("\n")
		}
		if m.healthError != "" {
			b.WriteString(m.styles.error.Render(m.healthError))
			b.WriteString("\n")
		}
	}

	if !compact {
		b.WriteString("\n")
		border := strings.Repeat("-", min(width, 72))
		if m.useUnicode {
			border = strings.Repeat("─", min(width, 72))
		}
		b.WriteString(m.styles.border.Render(border))
		b.WriteString("\n")
		help := i18n.Translate(m.client.Language, "cli.tui_footer_ascii")
		if m.useUnicode {
			help = i18n.Translate(m.client.Language, "cli.tui_footer_unicode")
		}
		b.WriteString(m.styles.muted.Render(help))
	}
	return lipgloss.NewStyle().MaxWidth(width).Render(strings.TrimRight(b.String(), "\n"))
}

func shortenURL(value string, limit int, lang string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return i18n.Translate(lang, "cli.tui_no_server")
	}
	if limit < 4 || lipgloss.Width(value) <= limit {
		return value
	}
	shortened := []rune(value)
	if limit > len(shortened) {
		return value
	}
	if limit <= 3 {
		return string(shortened[len(shortened)-limit:])
	}
	return "..." + string(shortened[len(shortened)-limit+3:])
}

func clientStartupBanner(client *HTTPClient, forceColor, configuredColor, configuredEmoji *bool, out io.Writer) banner.Banner {
	name := BinaryName()
	serverURL := client.BaseURL
	groups := [][]banner.Line{
		{{Plain: name + " · " + version.Version(), Fancy: "🚀 " + name + " · 📦 " + version.Version()}},
		{{Icon: "📡", Plain: "Server: " + serverURL}},
	}
	micro := name
	if serverURL != "" {
		micro += " " + serverURL
	}
	return banner.Banner{
		Groups:      groups,
		Micro:       micro,
		ForceColor:  forceColor,
		ConfigColor: configuredColor,
		Emoji:       configuredEmoji,
		Out:         out,
	}
}
