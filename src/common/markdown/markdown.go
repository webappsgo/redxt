// Package markdown renders untrusted CommonMark and sanitizes the result
// before it can be included in a server-rendered page.
package markdown

import (
	"bytes"
	"fmt"
	"html/template"
	"net/url"
	"strconv"
	"strings"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

var parser = goldmark.New()

var policy = func() *bluemonday.Policy {
	result := bluemonday.NewPolicy()
	result.AllowElements("p", "br", "strong", "em", "del", "blockquote", "ul", "ol", "li", "dl", "dt", "dd", "sup", "sub")
	result.AllowElements("h3", "h4", "h5", "h6", "hr", "pre", "code")
	result.AllowElements("table", "thead", "tbody", "tr", "th", "td")
	result.AllowAttrs("align").OnElements("th", "td")
	result.AllowAttrs("href", "title").OnElements("a")
	result.AllowURLSchemes("http", "https", "mailto")
	result.AllowRelativeURLs(true)
	result.RequireNoReferrerOnLinks(true)
	return result
}()

var strictPolicy = func() *bluemonday.Policy {
	result := bluemonday.NewPolicy()
	result.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li")
	result.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	result.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	result.AllowAttrs("class", "id").Globally()
	result.AllowURLSchemes("https")
	result.AllowRelativeURLs(true)
	result.RequireNoReferrerOnLinks(true)
	return result
}()

var operatorPagePolicy = func() *bluemonday.Policy {
	result := bluemonday.NewPolicy()
	result.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "del")
	result.AllowElements("table", "thead", "tbody", "tr", "th", "td", "pre", "code", "blockquote", "hr", "dl", "dt", "dd", "sup", "sub")
	result.AllowAttrs("align").OnElements("th", "td")
	result.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	result.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	result.AllowAttrs("class", "id").Globally()
	result.AllowURLSchemes("https")
	result.AllowRelativeURLs(true)
	result.RequireNoReferrerOnLinks(true)
	return result
}()

// RenderOperator renders and sanitizes one operator supplied page body.
// strict selects the reduced header/footer allow-list.
func RenderOperator(format, source string, strict bool) (template.HTML, error) {
	if len(source) > 256*1024 {
		return "", fmt.Errorf("body exceeds 256 KiB")
	}
	if format == "" {
		format = "md"
	}
	if strict && format != "html" {
		return "", fmt.Errorf("format %q is not allowed here", format)
	}
	var rendered string
	switch format {
	case "md":
		rendered = renderMarkdown(source, 2)
	case "html":
		shifted, err := shiftHTMLHeadings(source)
		if err != nil {
			return "", err
		}
		rendered = shifted
	case "txt":
		paragraphs := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n\n")
		for i, paragraph := range paragraphs {
			paragraphs[i] = "<p>" + template.HTMLEscapeString(strings.ReplaceAll(paragraph, "\n", " ")) + "</p>"
		}
		rendered = strings.Join(paragraphs, "\n")
	default:
		return "", fmt.Errorf("unknown format %q", format)
	}
	policy := operatorPagePolicy
	if strict {
		policy = strictPolicy
	}
	sanitized := policy.Sanitize(rendered)
	if linksToContact(sanitized) {
		return "", fmt.Errorf("body links to /server/contact")
	}
	return template.HTML(sanitized), nil
}

func shiftHTMLHeadings(source string) (string, error) {
	fragment, err := html.ParseFragment(strings.NewReader(source), &html.Node{Type: html.ElementNode, Data: "div", DataAtom: atom.Div})
	if err != nil {
		return "", err
	}
	var shift func(*html.Node)
	invalidDocument := false
	shift = func(node *html.Node) {
		if node.Type == html.ElementNode && (node.Data == "html" || node.Data == "head" || node.Data == "body") {
			invalidDocument = true
		}
		if node.Type == html.ElementNode && len(node.Data) == 2 && node.Data[0] == 'h' && node.Data[1] >= '1' && node.Data[1] <= '6' {
			level, _ := strconv.Atoi(node.Data[1:])
			level += 2
			if level > 6 {
				level = 6
			}
			node.Data = "h" + strconv.Itoa(level)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			shift(child)
		}
	}
	var out bytes.Buffer
	for _, node := range fragment {
		shift(node)
		if err := html.Render(&out, node); err != nil {
			return "", err
		}
	}
	if invalidDocument {
		return "", fmt.Errorf("HTML body must be a fragment")
	}
	return out.String(), nil
}

func linksToContact(source string) bool {
	root, err := html.Parse(strings.NewReader(source))
	if err != nil {
		return true
	}
	var visit func(*html.Node) bool
	visit = func(node *html.Node) bool {
		if node.Type == html.ElementNode && node.Data == "a" {
			for _, attr := range node.Attr {
				if attr.Key == "href" {
					parsed, err := url.Parse(attr.Val)
					if err == nil && strings.TrimRight(parsed.Path, "/") == "/server/contact" {
						return true
					}
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if visit(child) {
				return true
			}
		}
		return false
	}
	return visit(root)
}

// Render parses CommonMark with raw HTML disabled, moves headings down by
// headingOffset levels, then sanitizes the HTML with the shared allow-list.
func Render(source string, headingOffset int) template.HTML {
	return template.HTML(policy.Sanitize(renderMarkdown(source, headingOffset)))
}

func renderMarkdown(source string, headingOffset int) string {
	document := parser.Parser().Parse(text.NewReader([]byte(source)))
	if headingOffset != 0 {
		_ = ast.Walk(document, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
			if entering {
				if heading, ok := node.(*ast.Heading); ok {
					heading.Level += headingOffset
					if heading.Level > 6 {
						heading.Level = 6
					}
				}
			}
			return ast.WalkContinue, nil
		})
	}
	var rendered bytes.Buffer
	if err := parser.Renderer().Render(&rendered, []byte(source), document); err != nil {
		return ""
	}
	return rendered.String()
}
