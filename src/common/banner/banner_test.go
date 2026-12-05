package banner

import (
	"strings"
	"testing"
)

func testBanner() Banner {
	return Banner{
		Groups: [][]Line{
			{{Plain: "redxt · 1.2.3", Fancy: "🚀 redxt · 📦 1.2.3"}},
			{{Icon: "🔒", Plain: "Running in mode: production"}},
			{{Icon: "📡", Plain: "Listening on https://dns.example.test:8443"}},
			{{Icon: "✅", Plain: "Server started on December 04, 2026 at 18:19:15 EST"}},
		},
		Micro: "redxt https://dns.example.test:8443",
		After: []string{"Setup URL: https://dns.example.test:8443/server/administration/setup"},
	}
}

func TestRenderLayouts(t *testing.T) {
	tests := []struct {
		name  string
		width int
		plain bool
		want  []string
		omit  []string
	}{
		{name: "plain", width: 120, plain: true, want: []string{"redxt · 1.2.3", "Running in mode", "Listening on", "Server started on", "Setup URL:"}, omit: []string{"🚀", "📦", "🔒", "📡", "✅", "╭", "\x1b["}},
		{name: "small", width: 39, want: []string{"redxt https://dns.example.test:8443", "Setup URL:"}, omit: []string{"🚀", "Listening on", "╭"}},
		{name: "medium", width: 59, want: []string{"redxt · 1.2.3", "Running in mode", "Server started on"}, omit: []string{"🚀", "╭"}},
		{name: "large", width: 79, want: []string{"🚀", "🔒", "📡", "✅"}, omit: []string{"╭"}},
		{name: "x-large", width: 120, want: []string{"╭", "🚀", "🔒", "├", "✅", "╰"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			output := RenderAtWidth(testBanner(), test.width, test.plain, false)
			for _, want := range test.want {
				if !strings.Contains(output, want) {
					t.Errorf("banner does not contain %q:\n%s", want, output)
				}
			}
			for _, omit := range test.omit {
				if strings.Contains(output, omit) {
					t.Errorf("banner unexpectedly contains %q:\n%s", omit, output)
				}
			}
		})
	}
}

func TestLongLineFallsBackToLargeLayout(t *testing.T) {
	banner := testBanner()
	banner.Groups[2][0].Plain = "Listening on https://" + strings.Repeat("a", 100) + ".example.test"
	banner.Groups[2][0].Icon = "📡"
	output := RenderAtWidth(banner, 120, false, false)
	if strings.Contains(output, "╭") || !strings.Contains(output, "📡 Listening on https://") {
		t.Fatalf("long line did not fall back to large layout:\n%s", output)
	}
}

func TestRenderColorChangesOnlyFancyLines(t *testing.T) {
	banner := testBanner()
	output := RenderAtWidth(banner, 79, false, true)
	if !strings.Contains(output, "\x1b[36m🚀 redxt · 📦 1.2.3\x1b[0m") {
		t.Fatalf("large layout omitted configured ANSI color: %q", output)
	}
	plain := RenderAtWidth(banner, 120, true, true)
	if strings.Contains(plain, "\x1b[") {
		t.Fatalf("plain layout contains ANSI color: %q", plain)
	}
}

func TestRenderSanitizesControlCharactersAndPreservesAfterInSmallLayout(t *testing.T) {
	banner := testBanner()
	banner.Groups[0][0].Plain = "red\x1b[31mxt\nforged"
	banner.Micro = "red\x1b[31mxt\nforged https://example.test"
	banner.After = []string{"Setup URL: https://example.test/\x1b[2J"}
	output := RenderAtWidth(banner, 30, false, false)
	if strings.ContainsAny(output, "\x1b") || strings.Count(output, "\n") != 2 {
		t.Fatalf("banner contains unsanitized input: %q", output)
	}
	if !strings.Contains(output, "Setup URL: https://example.test/[2J") {
		t.Fatalf("small layout omitted its following line: %q", output)
	}
}
