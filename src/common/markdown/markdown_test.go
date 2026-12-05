package markdown

import (
	"strings"
	"testing"
)

func TestRenderParsesCommonMarkAndSanitizesRawHTML(t *testing.T) {
	rendered := string(Render("# Guide\n\n**bold** and `code`\n\n<script>alert(1)</script><img src=x onerror=alert(1)>\n\n[link](https://example.test)", 2))
	for _, want := range []string{"<h3>Guide</h3>", "<strong>bold</strong>", "<code>code</code>", "<a href=\"https://example.test\"", ">link</a>"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered Markdown omits %q: %s", want, rendered)
		}
	}
	for _, forbidden := range []string{"<script", "<img", "onerror"} {
		if strings.Contains(rendered, forbidden) {
			t.Errorf("rendered Markdown contains unsafe %q: %s", forbidden, rendered)
		}
	}
}

func TestRenderShiftsAndCapsHeadingLevels(t *testing.T) {
	rendered := string(Render("## Project\n\n##### Detail", 2))
	if !strings.Contains(rendered, "<h4>Project</h4>") || !strings.Contains(rendered, "<h6>Detail</h6>") {
		t.Fatalf("rendered heading levels = %s", rendered)
	}
}

func TestRenderOperatorFormatsAndSanitizes(t *testing.T) {
	tests := []struct {
		name, format, source string
		strict               bool
		want, forbid         string
	}{
		{name: "HTML headings", format: "html", source: `<h1>Title</h1><h5>Detail</h5><script>alert(1)</script>`, want: `<h3>Title</h3>`, forbid: "<script"},
		{name: "plain text", format: "txt", source: "first\nline\n\nsecond", want: "<p>first line</p>"},
		{name: "strict attributes", format: "html", strict: true, source: `<p class="ok" style="color:red">safe</p>`, want: `class="ok"`, forbid: "style="},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := RenderOperator(tt.format, tt.source, tt.strict)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(got), tt.want) {
				t.Errorf("rendered output %q does not contain %q", got, tt.want)
			}
			if tt.forbid != "" && strings.Contains(string(got), tt.forbid) {
				t.Errorf("rendered output contains forbidden %q: %s", tt.forbid, got)
			}
		})
	}
}

func TestRenderOperatorRejectsContactLinksAndOversizeBodies(t *testing.T) {
	if _, err := RenderOperator("html", `<a href="/server/contact">Contact</a>`, true); err == nil {
		t.Fatal("contact link was accepted")
	}
	if _, err := RenderOperator("md", strings.Repeat("x", 256*1024+1), false); err == nil {
		t.Fatal("oversize body was accepted")
	}
}
