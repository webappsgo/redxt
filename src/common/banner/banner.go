// Package banner renders the shared startup banner for every redxt binary.
package banner

import (
	"io"
	"os"
	"strings"
	"unicode"

	"charm.land/lipgloss/v2"
	"github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/logging"
	"golang.org/x/term"
)

// Line is one banner row. Plain is used by plain, small, and medium layouts;
// Fancy or Icon plus Plain is used by large and x-large layouts.
type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (line Line) fancy() string {
	switch {
	case line.Fancy != "":
		return line.Fancy
	case line.Icon != "":
		return line.Icon + " " + line.Plain
	default:
		return line.Plain
	}
}

// Banner holds ordered line groups, the micro layout, and unboxed lines that
// follow the banner in every layout.
type Banner struct {
	Groups      [][]Line
	Micro       string
	After       []string
	ForceColor  *bool
	ConfigColor *bool
	Emoji       *bool
	Out         io.Writer
}

// Render builds the banner using the current stdout terminal geometry.
func Render(b Banner) string {
	fd := int(os.Stdout.Fd())
	width, _, sizeErr := term.GetSize(fd)
	plain := sizeErr != nil || !term.IsTerminal(fd) || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" || !color.EmojiEnabled(b.Emoji)
	colorEnabled := color.ColorEnabledWithConfig(b.ForceColor, b.ConfigColor)
	return RenderAtWidth(b, width, plain, colorEnabled)
}

// RenderAtWidth renders a deterministic layout and is exported for binary
// tests that must not depend on the invoking terminal.
func RenderAtWidth(b Banner, width int, plain, useColor bool) string {
	b = sanitize(b)
	var output strings.Builder
	writeLines := func(fancy bool) {
		for _, group := range b.Groups {
			for _, line := range group {
				value := line.Plain
				if fancy {
					value = line.fancy()
				}
				for _, part := range wrapText(value, width) {
					if useColor && (fancy || plain) {
						part = color.Cyan(true, part)
					}
					output.WriteString(part)
					output.WriteByte('\n')
				}
			}
		}
	}
	switch {
	case plain:
		writeLines(false)
	case width < 40:
		if lipgloss.Width(b.Micro) <= width {
			output.WriteString(b.Micro)
			output.WriteByte('\n')
			break
		}
		if separator := strings.LastIndexByte(b.Micro, ' '); separator > 0 {
			writeResponsiveLine(&output, b.Micro[:separator], width)
			writeResponsiveLine(&output, b.Micro[separator+1:], width)
		} else {
			writeResponsiveLine(&output, b.Micro, width)
		}
	case width < 60:
		writeLines(false)
	case width < 80:
		writeLines(true)
	default:
		if box, ok := renderBox(b.Groups, width, useColor); ok {
			output.WriteString(box)
		} else {
			writeLines(true)
		}
	}
	for _, line := range b.After {
		writeResponsiveLine(&output, line, width)
	}
	return output.String()
}

func writeResponsiveLine(output *strings.Builder, value string, width int) {
	for _, part := range wrapText(value, width) {
		output.WriteString(part)
		output.WriteByte('\n')
	}
}

func wrapText(value string, width int) []string {
	if width < 1 || lipgloss.Width(value) <= width {
		return []string{value}
	}
	var lines []string
	var line strings.Builder
	lineWidth := 0
	for _, r := range value {
		part := string(r)
		partWidth := lipgloss.Width(part)
		if lineWidth > 0 && lineWidth+partWidth > width {
			lines = append(lines, line.String())
			line.Reset()
			lineWidth = 0
		}
		line.WriteString(part)
		lineWidth += partWidth
	}
	if line.Len() > 0 {
		lines = append(lines, line.String())
	}
	return lines
}

func renderBox(groups [][]Line, width int, useColor bool) (string, bool) {
	innerWidth := 0
	for _, group := range groups {
		for _, line := range group {
			value := line.fancy()
			if useColor {
				value = color.Cyan(true, value)
			}
			innerWidth = max(innerWidth, lipgloss.Width(value))
		}
	}
	if innerWidth+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", innerWidth+4)
	var output strings.Builder
	output.WriteString("╭" + bar + "╮\n")
	for groupIndex, group := range groups {
		if groupIndex > 0 {
			output.WriteString("├" + bar + "┤\n")
		}
		for _, line := range group {
			value := line.fancy()
			if useColor {
				value = color.Cyan(true, value)
			}
			output.WriteString("│  " + value + strings.Repeat(" ", innerWidth-lipgloss.Width(value)) + "  │\n")
		}
	}
	output.WriteString("╰" + bar + "╯\n")
	return output.String(), true
}

// Print writes a complete banner in one console transaction.
func Print(b Banner) {
	logging.ConsoleMu.Lock()
	defer logging.ConsoleMu.Unlock()
	out := b.Out
	if out == nil {
		out = os.Stdout
	}
	_, _ = io.WriteString(out, Render(b))
}

func sanitize(b Banner) Banner {
	b.Micro = clean(b.Micro)
	b.After = append([]string(nil), b.After...)
	groups := b.Groups
	b.Groups = make([][]Line, len(groups))
	for groupIndex, group := range groups {
		b.Groups[groupIndex] = make([]Line, len(group))
		for lineIndex, line := range group {
			b.Groups[groupIndex][lineIndex] = Line{
				Icon:  clean(line.Icon),
				Plain: clean(line.Plain),
				Fancy: clean(line.Fancy),
			}
		}
	}
	for index, line := range b.After {
		b.After[index] = clean(line)
	}
	return b
}

func clean(value string) string {
	var output strings.Builder
	for _, r := range value {
		if !unicode.IsControl(r) {
			output.WriteRune(r)
		}
	}
	return output.String()
}
