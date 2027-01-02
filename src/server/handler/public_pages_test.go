package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestPXEGuideIsServedAtSubdomainRootAndInProcessAlias(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.publicURLs = urlvars.New(urlvars.Options{Domain: "example.com", ProjectName: "redxt"})
	if !ts.handler.isPXEHost("pxe.example.com") {
		t.Fatalf("PXE host was not recognized; startup FQDN=%q", ts.handler.publicURLs.StartupFQDN())
	}

	pxeRoot := httptest.NewRecorder()
	rootRequest := httptest.NewRequest(http.MethodGet, "http://pxe.example.com/", nil)
	ts.handler.Index().ServeHTTP(pxeRoot, rootRequest)
	if pxeRoot.Code != http.StatusOK || pxeRoot.Header().Get("Location") != "" {
		t.Fatalf("PXE host root status=%d Location=%q, want direct 200", pxeRoot.Code, pxeRoot.Header().Get("Location"))
	}

	alias := httptest.NewRecorder()
	aliasRequest := httptest.NewRequest(http.MethodGet, "http://example.com/pxeboot", nil)
	ts.handler.Web().ServeHTTP(alias, aliasRequest)
	if alias.Code != http.StatusOK || alias.Header().Get("Location") != "" {
		t.Fatalf("/pxeboot status=%d Location=%q, want direct 200", alias.Code, alias.Header().Get("Location"))
	}
	pxeAlias := httptest.NewRecorder()
	pxeAliasRequest := httptest.NewRequest(http.MethodGet, "http://pxe.example.com/pxeboot", nil)
	ts.handler.Web().ServeHTTP(pxeAlias, pxeAliasRequest)
	if pxeAlias.Code != http.StatusOK || pxeAlias.Header().Get("Location") != "" {
		t.Fatalf("pxe host /pxeboot status=%d Location=%q, want direct 200", pxeAlias.Code, pxeAlias.Header().Get("Location"))
	}
	for _, response := range []*httptest.ResponseRecorder{pxeRoot, alias, pxeAlias} {
		for _, want := range []string{"PXE network boot", "TFTP access", "HTTP(S) downloads"} {
			if !strings.Contains(response.Body.String(), want) {
				t.Errorf("PXE guide omits %q", want)
			}
		}
	}
}

func TestPublicAboutPageUsesProjectContent(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Privacy.Consent.ShowUntilAcknowledged = true
	rec := ts.do(t, http.MethodGet, "/server/about", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /server/about status = %d, want %d", rec.Code, http.StatusOK)
	}
	for _, want := range []string{
		"redxt",
		"fully RFC-compliant DNS platform",
		"Authoritative primary and secondary DNS",
		"IP Geolocation by DB-IP",
		"consent-banner",
		`action="/server/consent"`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("About page omits %q", want)
		}
	}
	for _, want := range []string{
		`<footer class="site-footer">`,
		"Made with",
		`Last update:`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("default application footer omits %q", want)
		}
	}
	body := rec.Body.String()
	skip := strings.Index(body, `href="#navigation"`)
	dock := strings.Index(body, `class="banner-dock"`)
	consent := strings.Index(body, `class="cookie-banner consent-banner"`)
	header := strings.Index(body, `<header class="site-header">`)
	main := strings.Index(body, `<main id="main-content" class="site-main"`)
	if skip < 0 || dock <= skip || consent <= dock || header <= consent || main <= header {
		t.Fatalf("page chrome order is invalid: skip=%d dock=%d consent=%d header=%d main=%d", skip, dock, consent, header, main)
	}
	for _, want := range []string{
		`data-update-available="An update is available."`,
		`data-update-now="Update now"`,
		`data-update-later="Later"`,
	} {
		if !strings.Contains(body[dock:header], want) {
			t.Errorf("banner dock omits translated update label %q", want)
		}
	}
}

func TestDefaultFooterPageLinksUseRequiredSingleRowOrder(t *testing.T) {
	ts := newTestServer(t)
	page := ts.do(t, http.MethodGet, "/server/about", nil)
	body := page.Body.String()
	start := strings.Index(body, `<footer class="site-footer">`)
	end := strings.Index(body, `</footer>`)
	if page.Code != http.StatusOK || start < 0 || end <= start {
		t.Fatalf("GET /server/about did not render the public footer: status=%d", page.Code)
	}
	footer := body[start:end]
	linksStart := strings.Index(footer, `href="/server/about"`)
	if linksStart < 0 {
		t.Fatal("footer page-link row omits the About link")
	}
	pageLinks := footer[linksStart:]
	rowEnd := strings.Index(pageLinks, `</p>`)
	if rowEnd < 0 {
		t.Fatal("footer page-link row is not a paragraph")
	}
	pageLinks = pageLinks[:rowEnd]
	paths := []string{
		"/server/about", "/server/privacy", "/server/terms", "/server/help",
		"/server/docs/swagger",
		"https://github.com/webappsgo/redxt/tree/main/docs", "/server/preferences", "/server/preferences#language",
	}
	previous := -1
	for _, path := range paths {
		position := strings.Index(pageLinks, `href="`+path+`"`)
		if position <= previous {
			t.Errorf("footer page links do not contain %q in the required single-row order", path)
		}
		previous = position
	}
}

func TestPublicSitemapPagesUseSharedShellAndSubpageBreadcrumbs(t *testing.T) {
	ts := newTestServer(t)
	paths := ts.handler.PublicSitemapPages()
	if len(paths) == 0 {
		t.Fatal("PublicSitemapPages returned no pages")
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			page := ts.do(t, http.MethodGet, path, nil)
			if page.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want %d", path, page.Code, http.StatusOK)
			}
			body := page.Body.String()
			assertPublicPageConformance(t, path, body)
			for _, marker := range []string{
				`<header class="site-header">`,
				`<main id="main-content" class="site-main"`,
				`<footer class="site-footer">`,
			} {
				if !strings.Contains(body, marker) {
					t.Errorf("%s omits shared shell marker %q", path, marker)
				}
			}
			if count := strings.Count(body, `class="page-title"`); count != 1 {
				t.Errorf("%s has %d page titles, want exactly one", path, count)
			}
			if strings.HasPrefix(path, "/server/help/") || strings.HasPrefix(path, "/server/preferences/") && path != "/server/preferences/" {
				if !strings.Contains(body, `class="breadcrumb"`) {
					t.Errorf("%s is a public subpage without a hub breadcrumb", path)
				}
			}
		})
	}
}

func TestPublicSitemapInternalLinksResolve(t *testing.T) {
	ts := newTestServer(t)
	paths := ts.handler.PublicSitemapPages()
	links := make(map[string]string)
	for _, pagePath := range paths {
		page := ts.do(t, http.MethodGet, pagePath, nil)
		if page.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want %d", pagePath, page.Code, http.StatusOK)
		}
		root, err := html.Parse(strings.NewReader(page.Body.String()))
		if err != nil {
			t.Fatalf("parse %s: %v", pagePath, err)
		}
		var walk func(*html.Node)
		walk = func(node *html.Node) {
			if node.Type == html.ElementNode && node.Data == "a" {
				for _, attr := range node.Attr {
					if attr.Key != "href" {
						continue
					}
					target, ok := publicInternalLink(pagePath, attr.Val)
					if ok {
						if _, exists := links[target]; !exists {
							links[target] = pagePath
						}
					}
				}
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				walk(child)
			}
		}
		walk(root)
	}
	targets := make([]string, 0, len(links))
	for target := range links {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	for _, target := range targets {
		if target == "/server/docs/swagger" || target == "/server/docs/graphql" || target == "/server/healthz" {
			continue
		}
		t.Run(target, func(t *testing.T) {
			response := ts.do(t, http.MethodGet, target, nil)
			if response.Code >= http.StatusBadRequest {
				t.Errorf("link on %s resolves to %s with status %d", links[target], target, response.Code)
			}
		})
	}
}

func publicInternalLink(pagePath, href string) (string, bool) {
	href = strings.TrimSpace(href)
	if href == "" || strings.HasPrefix(href, "#") {
		return "", false
	}
	parsed, err := url.Parse(href)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || strings.HasPrefix(href, "//") {
		return "", false
	}
	base, err := url.Parse(pagePath)
	if err != nil {
		return "", false
	}
	resolved := base.ResolveReference(parsed)
	resolved.Fragment = ""
	target := resolved.EscapedPath()
	if target == "" {
		target = "/"
	}
	if resolved.RawQuery != "" {
		target += "?" + resolved.RawQuery
	}
	return target, true
}

func assertPublicPageConformance(t *testing.T, path, source string) {
	t.Helper()
	root, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatalf("parse rendered page: %v", err)
	}
	counts := map[string]int{}
	ids := map[string]int{}
	skipLinks := map[string]int{}
	var bodyNode *html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			if node.Data == "body" {
				bodyNode = node
			}
			counts[node.Data]++
			attrs := make(map[string]string, len(node.Attr))
			for _, attr := range node.Attr {
				attrs[attr.Key] = attr.Val
				if attr.Key == "id" {
					ids[attr.Val]++
				}
				if strings.EqualFold(attr.Key, "style") || strings.HasPrefix(strings.ToLower(attr.Key), "on") {
					t.Errorf("%s contains forbidden %s attribute on <%s>", path, attr.Key, node.Data)
				}
			}
			if node.Data == "a" && (attrs["href"] == "#main-content" || attrs["href"] == "#navigation") {
				skipLinks[attrs["href"]]++
			}
			if node.Data == "img" {
				if _, ok := attrs["alt"]; !ok {
					t.Errorf("%s contains an image without alt", path)
				}
			}
			if node.Data == "input" || node.Data == "select" || node.Data == "textarea" {
				if !htmlControlHasLabel(node) {
					t.Errorf("%s contains an unlabeled <%s>", path, node.Data)
				}
			}
			if node.Data == "table" {
				if !htmlSubtreeHasElement(node, "thead") {
					t.Errorf("%s contains a table without thead", path)
				}
				if !hasClassAncestor(node, "table-wrapper") {
					t.Errorf("%s contains a table outside .table-wrapper", path)
				}
			}
			if node.Data == "form" && strings.EqualFold(attrs["method"], http.MethodPost) {
				if !htmlSubtreeHasInput(node, "csrf_token") {
					t.Errorf("%s contains a POST form without csrf_token", path)
				}
			}
			if node.Data == "style" {
				t.Errorf("%s contains an inline style element", path)
			}
			if node.Data == "script" && attrs["type"] != "application/ld+json" && node.FirstChild != nil && strings.TrimSpace(node.FirstChild.Data) != "" {
				t.Errorf("%s contains an inline executable script", path)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	assertPublicBodyOrder(t, path, bodyNode)
	assertPublicHeaderConformance(t, path, bodyNode)
	if counts["main"] != 1 || counts["h1"] != 1 {
		t.Errorf("%s has %d main elements and %d h1 elements, want one each", path, counts["main"], counts["h1"])
	}
	for _, target := range []string{"#main-content", "#navigation"} {
		id := strings.TrimPrefix(target, "#")
		if skipLinks[target] != 1 || ids[id] != 1 {
			t.Errorf("%s skip link %q count=%d and target count=%d, want one each", path, target, skipLinks[target], ids[id])
		}
	}
}

func assertPublicHeaderConformance(t *testing.T, path string, body *html.Node) {
	t.Helper()
	var header *html.Node
	for child := body.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == "header" && nodeHasClass(child, "site-header") {
			header = child
			break
		}
	}
	if header == nil {
		t.Fatalf("%s has no direct public site header", path)
	}
	assertPublicNavigationConformance(t, path, header)
	var children []*html.Node
	for child := header.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	index := 0
	consume := func(predicate func(*html.Node) bool, label string) {
		if index >= len(children) || !predicate(children[index]) {
			t.Errorf("%s header child %d should be %s", path, index+1, label)
			return
		}
		index++
	}
	consume(func(n *html.Node) bool {
		return n.Data == "a" && nodeHasClass(n, "site-brand") && hasAttr(n, "href", "/")
	}, "the brand link to /")
	consume(func(n *html.Node) bool {
		return n.Data == "nav" && nodeHasClass(n, "nav-links") && hasAttr(n, "id", "navigation")
	}, "the navigation")
	if index < len(children) && children[index].Data == "label" && nodeHasClass(children[index], "nav-toggle") {
		index++
	}
	consume(func(n *html.Node) bool { return n.Data == "div" && nodeHasClass(n, "site-header-actions") }, ".site-header-actions")
	if index != len(children) {
		t.Errorf("%s header has unexpected <%s> child at position %d", path, children[index].Data, index+1)
	}
	var actions *html.Node
	for child := header.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && nodeHasClass(child, "site-header-actions") {
			actions = child
			break
		}
	}
	if actions == nil {
		return
	}
	var actionChildren []*html.Node
	for child := actions.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			actionChildren = append(actionChildren, child)
		}
	}
	if len(actionChildren) == 0 || actionChildren[0].Data != "a" || !nodeHasClass(actionChildren[0], "site-header-link") || !strings.HasPrefix(attrValue(actionChildren[0], "href"), "/server/preferences") {
		t.Errorf("%s guest header actions do not begin with the Preferences link", path)
	}
	if path == "/server/preferences" {
		if len(actionChildren) != 1 {
			t.Errorf("preferences hub has %d header actions, want only Preferences", len(actionChildren))
		}
		return
	}
	if len(actionChildren) != 2 || actionChildren[1].Data != "form" || !nodeHasClass(actionChildren[1], "theme-toggle-form") {
		t.Errorf("%s guest header actions should contain Preferences then the theme form", path)
		return
	}
	form := actionChildren[1]
	if !hasAttr(form, "method", "post") || attrValue(form, "action") != "/server/preferences" {
		t.Errorf("%s theme form must POST to /server/preferences", path)
	}
	if got := htmlInputNames(form); strings.Join(got, ",") != "csrf_token,theme" {
		t.Errorf("%s theme form fields = %v, want csrf_token and theme only", path, got)
	}
}

func assertPublicNavigationConformance(t *testing.T, path string, header *html.Node) {
	t.Helper()
	var navigation *html.Node
	for child := header.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == "nav" && nodeHasClass(child, "nav-links") {
			navigation = child
			break
		}
	}
	if navigation == nil {
		t.Fatalf("%s public header has no navigation", path)
	}
	currentCount := 0
	linkCount := 0
	for child := navigation.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != html.ElementNode {
			continue
		}
		linkCount++
		if child.Data != "a" || !nodeHasClass(child, "nav-link") {
			t.Errorf("%s navigation contains <%s> instead of a plain .nav-link anchor", path, child.Data)
			continue
		}
		if nodeHasClass(child, "active") {
			t.Errorf("%s navigation uses the forbidden active class", path)
		}
		if childAttr := attrValue(child, "aria-current"); childAttr != "" {
			if childAttr != "page" {
				t.Errorf("%s navigation aria-current = %q, want page", path, childAttr)
			}
			currentCount++
		}
		linkPath := attrValue(child, "href")
		parsed, err := url.Parse(linkPath)
		if err != nil {
			t.Errorf("%s navigation link has invalid href %q", path, linkPath)
		} else {
			switch parsed.Path {
			case "/server/about", "/server/help", "/server/privacy", "/server/terms", "/server/preferences", "/server/docs/swagger", "/server/docs/graphql", "/server/contact":
				t.Errorf("%s footer-only path %q appears in navigation", path, parsed.Path)
			}
		}
		for nested := child.FirstChild; nested != nil; nested = nested.NextSibling {
			if nested.Type == html.ElementNode {
				t.Errorf("%s navigation link %q contains nested <%s>", path, linkPath, nested.Data)
			}
		}
		words := strings.Fields(htmlNodeText(child))
		if len(words) == 0 || len(words) > 2 {
			t.Errorf("%s navigation label %q has %d words, want one or two", path, htmlNodeText(child), len(words))
		}
		if strings.Contains(strings.ToLower(htmlNodeText(child)), "install") {
			t.Errorf("%s navigation contains install wording", path)
		}
	}
	if currentCount > 1 {
		t.Errorf("%s navigation has %d current-page links, want at most one", path, currentCount)
	}
	if path == "/" && linkCount == 1 && attrValue(navigation.FirstChild, "href") == "/" {
		t.Error("homepage navigation renders Home as its only link")
	}
}

func htmlNodeText(node *html.Node) string {
	var text strings.Builder
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.TextNode {
			text.WriteString(current.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return strings.TrimSpace(text.String())
}

func attrValue(node *html.Node, key string) string {
	for _, attr := range node.Attr {
		if attr.Key == key {
			return attr.Val
		}
	}
	return ""
}

func htmlInputNames(node *html.Node) []string {
	var names []string
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.ElementNode && current.Data == "input" {
			if name := attrValue(current, "name"); name != "" {
				names = append(names, name)
			}
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return names
}

func assertPublicBodyOrder(t *testing.T, path string, body *html.Node) {
	t.Helper()
	if body == nil {
		t.Fatalf("%s has no body element", path)
	}
	var children []*html.Node
	for child := body.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	index := 0
	consume := func(predicate func(*html.Node) bool, label string, optional bool) {
		if index < len(children) && predicate(children[index]) {
			index++
			return
		}
		if !optional {
			t.Errorf("%s body child %d should be %s", path, index+1, label)
		}
	}
	classIs := func(node *html.Node, class string) bool { return nodeHasClass(node, class) }
	consume(func(n *html.Node) bool { return n.Data == "a" && hasAttr(n, "href", "#main-content") }, "skip-to-main link", false)
	consume(func(n *html.Node) bool { return n.Data == "a" && hasAttr(n, "href", "#navigation") }, "skip-to-navigation link", false)
	for index < len(children) && classIs(children[index], "site-banner") {
		index++
	}
	consume(func(n *html.Node) bool { return classIs(n, "banner-dock") }, ".banner-dock", false)
	consume(func(n *html.Node) bool { return n.Data == "input" && hasAttr(n, "id", "nav-toggle") }, "nav-toggle checkbox", true)
	consume(func(n *html.Node) bool { return n.Data == "header" && classIs(n, "site-header") }, "site header", false)
	consume(func(n *html.Node) bool {
		return n.Data == "main" && hasAttr(n, "id", "main-content") && classIs(n, "site-main")
	}, "site main", false)
	consume(func(n *html.Node) bool { return n.Data == "footer" && classIs(n, "site-footer") }, "site footer", false)
	consume(func(n *html.Node) bool { return n.Data == "nav" && classIs(n, "nav-panel") }, ".nav-panel", true)
	consume(func(n *html.Node) bool { return n.Data == "label" && classIs(n, "nav-overlay") }, ".nav-overlay", true)
	consume(func(n *html.Node) bool { return n.Data == "div" && hasAttr(n, "id", "toast-container") }, "toast region", false)
	consume(func(n *html.Node) bool { return n.Data == "dialog" && classIs(n, "confirm-dialog") }, "confirmation dialog", true)
	consume(func(n *html.Node) bool { return n.Data == "noscript" }, "tracking noscript pixel", true)
	consume(func(n *html.Node) bool { return n.Data == "script" }, "final script", false)
	if index != len(children) {
		t.Errorf("%s has unexpected body child <%s> at position %d", path, children[index].Data, index+1)
	}
	for _, attr := range body.Attr {
		if attr.Key != "class" {
			t.Errorf("%s body has unexpected %q attribute", path, attr.Key)
		}
	}
}

func nodeHasClass(node *html.Node, class string) bool {
	for _, attr := range node.Attr {
		if attr.Key == "class" {
			for _, candidate := range strings.Fields(attr.Val) {
				if candidate == class {
					return true
				}
			}
		}
	}
	return false
}

func hasAttr(node *html.Node, key, value string) bool {
	for _, attr := range node.Attr {
		if attr.Key == key && attr.Val == value {
			return true
		}
	}
	return false
}

func htmlControlHasLabel(node *html.Node) bool {
	id, controlType := "", ""
	for _, attr := range node.Attr {
		switch attr.Key {
		case "id":
			id = attr.Val
		case "type":
			controlType = strings.ToLower(attr.Val)
		case "aria-label", "aria-labelledby":
			if strings.TrimSpace(attr.Val) != "" {
				return true
			}
		}
	}
	if node.Data == "input" && (controlType == "hidden" || controlType == "submit" || controlType == "button" || controlType == "reset" || controlType == "image") {
		return true
	}
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Type == html.ElementNode && parent.Data == "label" {
			return true
		}
	}
	return id != "" && htmlDocumentHasLabelFor(node, id)
}

func htmlDocumentHasLabelFor(node *html.Node, id string) bool {
	for root := node; root.Parent != nil; root = root.Parent {
		node = root
	}
	var found bool
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.ElementNode && current.Data == "label" {
			for _, attr := range current.Attr {
				if attr.Key == "for" && attr.Val == id {
					found = true
					return
				}
			}
		}
		for child := current.FirstChild; child != nil && !found; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return found
}

func htmlSubtreeHasElement(node *html.Node, name string) bool {
	if node.Type == html.ElementNode && node.Data == name {
		return true
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if htmlSubtreeHasElement(child, name) {
			return true
		}
	}
	return false
}

func hasClassAncestor(node *html.Node, class string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Type != html.ElementNode {
			continue
		}
		for _, attr := range parent.Attr {
			if attr.Key == "class" {
				for _, candidate := range strings.Fields(attr.Val) {
					if candidate == class {
						return true
					}
				}
			}
		}
	}
	return false
}

func htmlSubtreeHasInput(node *html.Node, name string) bool {
	if node.Type == html.ElementNode && node.Data == "input" {
		for _, attr := range node.Attr {
			if attr.Key == "name" && attr.Val == name {
				return true
			}
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if htmlSubtreeHasInput(child, name) {
			return true
		}
	}
	return false
}

func TestOperatorFooterExtendsDefaultApplicationFooter(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Branding.Content = map[string]config.BrandingContent{
		"footer": {Format: "html", Body: config.LocalizedBody{Text: "Operator footer", Present: true}},
	}
	page := ts.do(t, http.MethodGet, "/server/about", nil)
	body := page.Body.String()
	footer := strings.Index(body, `<footer class="site-footer">`)
	custom := strings.Index(body, `<div class="site-footer-branding">`)
	footerClose := strings.Index(body, `</footer>`)
	if page.Code != http.StatusOK || footer < 0 || custom <= footer || footerClose <= custom || !strings.Contains(body, "Operator footer") || !strings.Contains(body, "Made with") {
		t.Fatalf("operator footer did not extend the default footer: status=%d footer=%d custom=%d", page.Code, footer, custom)
	}
}

func TestHomepageUsesDeclaredSectionsAndSharedComponents(t *testing.T) {
	ts := newTestServer(t)
	page := httptest.NewRecorder()
	ts.handler.Index().ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	if page.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want %d (%s)", page.Code, http.StatusOK, page.Body.String())
	}
	body := page.Body.String()
	assertPublicPageConformance(t, "/", body)
	for _, want := range []string{
		`class="site-main page-home"`,
		`class="page-header page-header--hero text-center stack"`,
		`id="homepage-action-login"`,
		`id="homepage-section-getting-started"`,
		`class="stack" id="homepage-section-getting-started"`,
		`class="text-muted text-center"`,
		`id="homepage-item-getting-started-about"`,
		`id="homepage-item-getting-started-help"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("homepage is missing %q", want)
		}
	}
	if strings.Contains(body, "readthedocs.io") || strings.Contains(body, `id="homepage-action-documentation"`) {
		t.Fatal("homepage links to an unconfigured documentation host")
	}
}

func TestHomepageRendersUnlinkedItemsAsCards(t *testing.T) {
	ts := newTestServer(t)
	payload := ts.handler.homePage("en")
	payload.Sections[0].Items[0].URL = ""
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	page := ts.handler.page(rec, req, payload.Title, payload)
	if err := ts.handler.templates.Render(rec, http.StatusOK, "home", page); err != nil {
		t.Fatalf("render homepage: %v", err)
	}
	body := rec.Body.String()
	card := `<div class="hub-link" id="homepage-item-getting-started-about"><span class="hub-title">About</span>`
	if !strings.Contains(body, card) {
		t.Fatalf("homepage omitted unlinked card markup: %s", body)
	}
	if strings.Contains(body, `id="homepage-item-getting-started-about" href=`) {
		t.Fatal("unlinked homepage item rendered as a link")
	}
}

func TestOfflineCacheMarkersUseRenderedPreferenceVariant(t *testing.T) {
	ts := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	ts.mux.ServeHTTP(rec, req)
	if rec.Header().Get("X-Offline-Cache") != "public" || rec.Header().Get("X-Offline-Variant") != "dark.en.e0p0a0c0" {
		t.Fatalf("default offline headers = %v", rec.Header())
	}
	if got := rec.Header().Values("Vary"); len(got) != 2 || got[0] != "Cookie" || got[1] != "Accept-Language" {
		t.Fatalf("Vary = %v", got)
	}
	if !strings.Contains(rec.Body.String(), `name="offline-variant" content="dark.en.e0p0a0c0"`) {
		t.Fatal("public page omitted its offline variant meta")
	}

	consent := &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":true}`)}
	localized := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	localized.Header.Set("Accept", "text/html")
	localized.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	localized.AddCookie(&http.Cookie{Name: ts.handler.config.Server.I18n.CookieName, Value: "ja"})
	localized.AddCookie(consent)
	localized.AddCookie(&http.Cookie{Name: "ccpa_opt_out", Value: "true"})
	localizedRec := httptest.NewRecorder()
	ts.mux.ServeHTTP(localizedRec, localized)
	if got, want := localizedRec.Header().Get("X-Offline-Variant"), "light.ja.e1p1a1c1"; got != want {
		t.Fatalf("localized offline variant = %q, want %q", got, want)
	}

	private := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	private.Header.Set("Accept", "text/html")
	private.AddCookie(&http.Cookie{Name: ts.handler.SessionCookieName(), Value: "present"})
	privateRec := httptest.NewRecorder()
	ts.mux.ServeHTTP(privateRec, private)
	if got := privateRec.Header().Get("X-Offline-Cache"); got != "" {
		t.Fatalf("authenticated page offline marker = %q, want absent", got)
	}

	formPage := httptest.NewRecorder()
	formRequest := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	formRequest.Header.Set("Accept", "text/html")
	ts.mux.ServeHTTP(formPage, formRequest)
	if got := formPage.Header().Get("X-Offline-Cache"); got != "" {
		t.Fatalf("page with its own form offline marker = %q, want absent", got)
	}
}

func TestTermsPageAndAPIUseBuiltInAndOperatorSource(t *testing.T) {
	ts := newTestServer(t)
	page := ts.do(t, http.MethodGet, "/server/terms", nil)
	for _, want := range []string{"Terms of Service", "Acceptance", "United States", "server/security/policy"} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), want) {
			t.Fatalf("built-in Terms page missing %q: status=%d body=%s", want, page.Code, page.Body.String())
		}
	}
	page = ts.do(t, http.MethodGet, "/server/terms?lang=de", nil)
	for _, want := range []string{"Nutzungsbedingungen", "Zulässige Nutzung", "Vereinigten Staaten"} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), want) {
			t.Errorf("German built-in Terms page missing %q: status=%d", want, page.Code)
		}
	}
	if strings.Contains(page.Body.String(), "Terms of Service") {
		t.Fatal("German built-in Terms page contains the English title")
	}
	var builtIn struct {
		Data termsResponse `json:"data"`
	}
	response := ts.do(t, http.MethodGet, ts.base+"/server/terms", nil)
	if err := json.Unmarshal(response.Body.Bytes(), &builtIn); err != nil || response.Code != http.StatusOK || builtIn.Data.Format != "markdown" || !strings.Contains(builtIn.Data.Content, "Using redxt") {
		t.Fatalf("built-in Terms API: status=%d data=%+v error=%v", response.Code, builtIn.Data, err)
	}
	pageJSONRequest := httptest.NewRequest(http.MethodGet, "/server/terms", nil)
	pageJSONRequest.Header.Set("Accept", "application/json")
	pageJSON := httptest.NewRecorder()
	ts.mux.ServeHTTP(pageJSON, pageJSONRequest)
	if pageJSON.Code != http.StatusOK || pageJSON.Body.String() != response.Body.String() {
		t.Fatalf("Terms page JSON = %d %s, want paired API response %s", pageJSON.Code, pageJSON.Body.String(), response.Body.String())
	}
	ts.handler.config.Server.Branding.Content = map[string]config.BrandingContent{}
	ts.handler.config.Server.Branding.Content["terms"] = config.BrandingContent{
		Format: "md", Body: config.LocalizedBody{Text: "## Custom {app_name}", Present: true},
	}
	response = ts.do(t, http.MethodGet, ts.base+"/server/terms", nil)
	var custom struct {
		Data termsResponse `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &custom); err != nil || response.Code != http.StatusOK || custom.Data.Format != "markdown" || custom.Data.Content != "## Custom redxt" {
		t.Fatalf("custom Terms API: status=%d data=%+v error=%v", response.Code, custom.Data, err)
	}
}

func TestPublicLandingPageUsesProjectContentAndSharedShell(t *testing.T) {
	ts := newTestServer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept", "text/html")
	ts.handler.Index().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want %d", rec.Code, http.StatusOK)
	}
	for _, want := range []string{"<h1 class=\"page-title\">redxt</h1>", "fully RFC-compliant DNS platform", `id="homepage-action-login"`, `id="homepage-section-getting-started"`, `href="/server/auth/login"`, `rel="manifest"`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("Landing page omits %q", want)
		}
	}
}

func TestServerRootRedirectsToAbout(t *testing.T) {
	ts := newTestServer(t)
	rec := ts.do(t, http.MethodGet, "/server", nil)
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/server/about" {
		t.Fatalf("GET /server: status = %d, location = %q, want 301 to /server/about", rec.Code, rec.Header().Get("Location"))
	}
}

func TestConsentBannerHonorsGlobalPrivacyControl(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Privacy.Consent.ShowUntilAcknowledged = true
	req := httptest.NewRequest(http.MethodGet, "/server/about?lang=de", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-GPC", "1")
	rec := httptest.NewRecorder()
	ts.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /server/about with GPC status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Global Privacy Control wurde erkannt.") || strings.Contains(body, "Global Privacy Control was detected") || strings.Contains(body, `value="accept"`) {
		t.Fatalf("GPC banner does not preserve opt-out: %s", body)
	}
}

func TestConsentBannerIsOmittedFromPreferencesPage(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Privacy.Consent.ShowUntilAcknowledged = true
	response := ts.do(t, http.MethodGet, "/server/preferences", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/preferences status = %d, want %d", response.Code, http.StatusOK)
	}
	if strings.Contains(response.Body.String(), `class="cookie-banner consent-banner"`) {
		t.Fatal("preferences page rendered the consent banner despite having its own consent controls")
	}
}

func TestPreferencesCookieHeadingUsesRequestLanguage(t *testing.T) {
	ts := newTestServer(t)
	response := ts.do(t, http.MethodGet, "/server/preferences?lang=de", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("GET German preferences page status = %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), "Cookie-Einstellungen") {
		t.Fatal("preferences cookie heading was not translated for the request language")
	}
}

func TestUnsupportedRegionalQueryLanguageFallsBackToEnglishWithoutCookie(t *testing.T) {
	ts := newTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/preferences?lang=es-MX", nil)
	request.Header.Set("Accept-Language", "de")
	request.AddCookie(&http.Cookie{Name: ts.handler.config.Server.I18n.CookieName, Value: "fr"})
	response := httptest.NewRecorder()
	ts.handler.Web().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET preferences with unsupported explicit language status = %d", response.Code)
	}
	body := response.Body.String()
	if !strings.Contains(body, `<html lang="en"`) || !strings.Contains(body, "Appearance") {
		t.Fatal("unsupported explicit language did not resolve to English")
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == ts.handler.config.Server.I18n.CookieName {
			t.Fatalf("unsupported explicit language wrote a language cookie: %+v", cookie)
		}
	}
}

func TestPrivacyPageUsesRequestLanguageForBuiltInCopy(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Privacy.Data.Sold = true
	response := ts.do(t, http.MethodGet, "/server/privacy?lang=de", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("GET German privacy page status = %d", response.Code)
	}
	body := response.Body.String()
	for _, want := range []string{"Datenschutz", "Erfasste Daten", "Datenschutzrechte in Kalifornien", "E-Mail-Adresse", "Kontoinformationen"} {
		if !strings.Contains(body, want) {
			t.Errorf("German privacy page omits translated text %q", want)
		}
	}
	if strings.Contains(body, "Data We Collect") {
		t.Fatal("German privacy page contains the English built-in data heading")
	}
}

func TestTemporaryLockoutMessageLocalizesMinuteCount(t *testing.T) {
	ts := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/server/auth/login?lang=de", nil)
	response := httptest.NewRecorder()
	ts.handler.renderErr(response, req, "message", "Login", messageData{}, &service.AccountLockedError{RetryAfter: 1234 * time.Minute})
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "1.234 Minuten") {
		t.Fatalf("localized account lockout message = %d: %s", response.Code, response.Body.String())
	}
}

func TestBuildDatesUseLocaleAndServerTimezone(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	previousEpoch, previousSite := version.BuildEpoch(), version.OfficialSite()
	t.Cleanup(func() {
		version.Set("", "", strconv.FormatInt(previousEpoch, 10), previousSite)
	})
	version.Set("", "", strconv.FormatInt(time.Date(2025, time.December, 5, 1, 5, 13, 0, time.UTC).Unix(), 10), previousSite)

	ts := newTestServer(t)
	ts.handler.config.Server.Branding.Content = map[string]config.BrandingContent{
		"footer": {Format: "html", Body: config.LocalizedBody{Text: "{build_datetime} {current_year}", Present: true}},
	}
	req := httptest.NewRequest(http.MethodGet, "/server/privacy?lang=de", nil)
	format, operatorFooter, ok := ts.handler.operatorSource(req, "footer")
	if !ok || format != "html" || !strings.Contains(operatorFooter, "04.12.2025 20:05:13 EST 2027") {
		t.Fatalf("operator footer placeholders = (%q, %q, %v)", format, operatorFooter, ok)
	}
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("GET German privacy page status = %d", response.Code)
	}
	for _, want := range []string{"04.12.2025", "04.12.2025 20:05:13 EST"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("localized build date output is missing %q", want)
		}
	}
}

func TestPublicPagesSupportPlainTextNegotiation(t *testing.T) {
	ts := newTestServer(t)
	for _, path := range []string{"/server/about", "/server/help", "/server/privacy", "/server/terms", "/server/dpo", "/server/preferences"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Accept", "text/plain")
			rec := httptest.NewRecorder()
			ts.mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want %d", path, rec.Code, http.StatusOK)
			}
			if got := rec.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
				t.Fatalf("GET %s Content-Type = %q, want text/plain", path, got)
			}
			if strings.TrimSpace(rec.Body.String()) == "" {
				t.Fatalf("GET %s returned an empty text representation", path)
			}
		})
	}
}

func TestDPOPageAndAPIUsePublicContactFallbackWithoutPublishingAdmin(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Contact.Admin.Email = "private-admin@example.com"
	ts.handler.config.Server.Contact.General.Email = "general@example.com"
	ts.handler.resolveOrigin = func(*http.Request) (string, string) { return "https", "https://public.example" }

	page := ts.do(t, http.MethodGet, "/server/dpo", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET /server/dpo = %d: %s", page.Code, page.Body.String())
	}
	if !strings.Contains(page.Body.String(), `href="mailto:general@example.com"`) || strings.Contains(page.Body.String(), "private-admin@example.com") || !strings.Contains(page.Body.String(), `href="/server/privacy"`) {
		t.Fatalf("DPO page did not use the public general-contact fallback safely: %s", page.Body.String())
	}

	api := ts.do(t, http.MethodGet, ts.base+"/server/dpo", nil)
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Name       string `json:"name"`
			Email      string `json:"email"`
			PrivacyURL string `json:"privacy_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode DPO API response: %v", err)
	}
	if api.Code != http.StatusOK || !envelope.OK || envelope.Data.Email != "general@example.com" || envelope.Data.PrivacyURL != "https://public.example/server/privacy" {
		t.Fatalf("DPO API response = %d %+v", api.Code, envelope)
	}
	if strings.Contains(api.Body.String(), "private-admin@example.com") {
		t.Fatal("DPO API exposed the admin contact")
	}

	tests := []struct {
		name      string
		dpo       string
		general   string
		wantEmail string
		wantLink  bool
	}{
		{name: "DPO email wins", dpo: "dpo@example.com", general: "general@example.com", wantEmail: "dpo@example.com"},
		{name: "no public address links to security", wantLink: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ts.handler.config.Server.Contact.DPO.Email = tc.dpo
			ts.handler.config.Server.Contact.General.Email = tc.general
			rec := ts.do(t, http.MethodGet, "/server/dpo", nil)
			if rec.Code != http.StatusOK || (tc.wantEmail != "" && !strings.Contains(rec.Body.String(), "mailto:"+tc.wantEmail)) || (tc.wantLink && !strings.Contains(rec.Body.String(), `href="/server/security"`)) {
				t.Fatalf("DPO fallback page = %d: %s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "private-admin@example.com") {
				t.Fatal("DPO page exposed the admin contact")
			}
		})
	}

	ts.handler.resolveOrigin = func(*http.Request) (string, string) { return "http", "http://site.b32.i2p" }
	i2pPage := ts.do(t, http.MethodGet, "/server/dpo", nil)
	i2pAPI := ts.do(t, http.MethodGet, ts.base+"/server/dpo", nil)
	if i2pPage.Code != http.StatusOK || strings.Contains(i2pPage.Body.String(), "mailto:") {
		t.Fatalf("I2P DPO page exposed an email: %d %s", i2pPage.Code, i2pPage.Body.String())
	}
	if i2pAPI.Code != http.StatusOK || strings.Contains(i2pAPI.Body.String(), "general@example.com") || strings.Contains(i2pAPI.Body.String(), "dpo@example.com") {
		t.Fatalf("I2P DPO API exposed an email: %d %s", i2pAPI.Code, i2pAPI.Body.String())
	}
	i2pPrivacy := ts.do(t, http.MethodGet, "/server/privacy", nil)
	if i2pPrivacy.Code != http.StatusOK || strings.Contains(i2pPrivacy.Body.String(), "mailto:") || strings.Contains(i2pPrivacy.Body.String(), "general@example.com") || strings.Contains(i2pPrivacy.Body.String(), "dpo@example.com") {
		t.Fatalf("I2P privacy page exposed a contact email: %d %s", i2pPrivacy.Code, i2pPrivacy.Body.String())
	}

	ts.handler.config.Server.Tor.ContactEmail = "tor@example.onion"
	ts.handler.resolveOrigin = func(*http.Request) (string, string) { return "http", "http://hidden.onion" }
	torPage := ts.do(t, http.MethodGet, "/server/dpo", nil)
	if torPage.Code != http.StatusOK || !strings.Contains(torPage.Body.String(), "mailto:tor@example.onion") || strings.Contains(torPage.Body.String(), "general@example.com") {
		t.Fatalf("Tor DPO page did not use only the Tor contact email: %d %s", torPage.Code, torPage.Body.String())
	}
}

func TestPublicAboutAPIIsTheMarkdownSource(t *testing.T) {
	ts := newTestServer(t)
	rec := ts.do(t, http.MethodGet, ts.base+"/server/about", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET About API status = %d, want %d", rec.Code, http.StatusOK)
	}
	var envelope struct {
		OK   bool          `json:"ok"`
		Data aboutResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode About API response: %v", err)
	}
	if !envelope.OK {
		t.Fatal("About API envelope is not successful")
	}
	if envelope.Data.Title != "redxt" || envelope.Data.Format != "markdown" {
		t.Fatalf("About API data = %+v", envelope.Data)
	}
	if !strings.Contains(envelope.Data.Content, "Authoritative primary and secondary DNS") {
		t.Fatal("About API content omits product features")
	}
}

func TestPublicHelpPageAndAPIShareCurrentHelpContent(t *testing.T) {
	previousSite := version.OfficialSite()
	version.Set("", "", "", "https://redxt.us")
	t.Cleanup(func() {
		version.Set("", "", "", previousSite)
	})

	ts := newTestServer(t)
	page := ts.do(t, http.MethodGet, "/server/help", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET /server/help status = %d, want %d", page.Code, http.StatusOK)
	}
	for _, want := range []string{"Getting started", "/server/healthz", "dig @redxt.us redxt.us SOA", "redxt-cli"} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("Help page omits %q", want)
		}
	}

	api := ts.do(t, http.MethodGet, ts.base+"/server/help", nil)
	if api.Code != http.StatusOK {
		t.Fatalf("GET Help API status = %d, want %d", api.Code, http.StatusOK)
	}
	var envelope struct {
		OK   bool         `json:"ok"`
		Data helpResponse `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode Help API response: %v", err)
	}
	if !envelope.OK || envelope.Data.Format != "markdown" || len(envelope.Data.Pages) != 1 || envelope.Data.Pages[0].Path != "/server/help/mcp" {
		t.Fatalf("Help API data = %+v, want current registered-page set", envelope.Data)
	}
	if !strings.Contains(envelope.Data.Content, "redxt-cli") {
		t.Fatal("Help API content differs from the rendered page")
	}
}

func TestConfiguredHelpMarkdownAppearsInPageAndAPI(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Pages.Help.Content = "## Resolver policy\n\nUse the DNS service configured by the operator."
	page := ts.do(t, http.MethodGet, "/server/help", nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Resolver policy") || !strings.Contains(page.Body.String(), "configured by the operator") {
		t.Fatalf("GET /server/help omitted configured Markdown: status=%d body=%s", page.Code, page.Body.String())
	}
	api := ts.do(t, http.MethodGet, ts.base+"/server/help", nil)
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), "Resolver policy") || !strings.Contains(api.Body.String(), "configured by the operator") {
		t.Fatalf("GET Help API omitted configured Markdown: status=%d body=%s", api.Code, api.Body.String())
	}
}

func TestPublicPageRegistryRoutesAndHubListsStayInSync(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "page-registry")
	for _, hub := range []struct {
		name string
		path string
	}{
		{name: "help", path: "/server/help"},
		{name: "preferences", path: "/server/preferences"},
	} {
		declared := ts.handler.enabledPageEntries(hub.name)
		entries := ts.handler.routeRegistry.PageRegistry().Child(hub.name).Entries()
		if len(entries) != len(declared) {
			t.Fatalf("%s page registry has %d entries, declarations have %d", hub.name, len(entries), len(declared))
		}
		for index, page := range entries {
			if page.Path != declared[index].Path || page.Order != declared[index].Order {
				t.Fatalf("%s page registry entry %d = %+v, declaration = %+v", hub.name, index, page, declared[index])
			}
		}
		hubPage := ts.do(t, http.MethodGet, hub.path, nil)
		if hubPage.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want %d", hub.path, hubPage.Code, http.StatusOK)
		}
		lastOrder := 0
		for _, entry := range entries {
			cookies := []*http.Cookie(nil)
			if entry.Path == "/server/preferences/tokens" {
				cookies = []*http.Cookie{session}
			}
			page := ts.do(t, http.MethodGet, entry.Path, nil, cookies...)
			if page.Code != http.StatusOK || !strings.Contains(page.Header().Get("Content-Type"), "text/html") {
				t.Errorf("registered page %s = %d %q, want HTML 200", entry.Path, page.Code, page.Header().Get("Content-Type"))
			}
			if entry.Order < lastOrder {
				t.Errorf("%s registry order decreases at %s", hub.name, entry.Path)
			}
			lastOrder = entry.Order
			if got := strings.Count(hubPage.Body.String(), `href="`+entry.Path+`"`); got != 1 {
				t.Errorf("hub %s lists %s %d times, want once", hub.path, entry.Path, got)
			}
		}
	}
	api := ts.do(t, http.MethodGet, ts.base+"/server/help", nil)
	var envelope struct {
		OK   bool         `json:"ok"`
		Data helpResponse `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil || !envelope.OK {
		t.Fatalf("decode help registry API: %v: %s", err, api.Body.String())
	}
	entries := ts.handler.routeRegistry.PageRegistry().Child("help").Entries()
	if len(envelope.Data.Pages) != len(entries) {
		t.Fatalf("help JSON page count = %d, registry has %d", len(envelope.Data.Pages), len(entries))
	}
	for index, entry := range entries {
		if envelope.Data.Pages[index].Path != entry.Path || envelope.Data.Pages[index].Title != i18n.Translate("en", entry.TitleKey) {
			t.Errorf("help JSON page %d = %+v, registry entry = %+v", index, envelope.Data.Pages[index], entry)
		}
	}
}

func TestMCPHelpPageAndAPIExposeTheSameLiveGuide(t *testing.T) {
	ts := newTestServer(t)
	page := ts.do(t, http.MethodGet, "/server/help/mcp", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET /server/help/mcp status = %d, want %d", page.Code, http.StatusOK)
	}
	body := page.Body.String()
	if strings.Count(body, `<h1 class="page-title">`) != 1 || strings.Contains(body, ` style=`) || strings.Contains(body, `<style`) {
		t.Fatal("MCP help page violates the shared one-title or no-inline-style shell")
	}
	if strings.Count(body, `class="breadcrumb"`) != 1 || !strings.Contains(body, `href="/server/help"`) {
		t.Fatal("MCP help page must have one breadcrumb back to the Help hub")
	}
	last := -1
	for _, anchor := range []string{`id="overview"`, `id="endpoint"`, `id="authentication"`, `id="connect"`, `id="tools"`, `id="limits"`, `id="troubleshooting"`, `id="project"`} {
		position := strings.Index(body, anchor)
		if position <= last {
			t.Fatalf("required MCP section %s is missing or out of order", anchor)
		}
		last = position
		if !strings.Contains(body, `id="`+strings.TrimSuffix(strings.TrimPrefix(anchor, `id="`), `"`)+`" aria-labelledby=`) {
			t.Errorf("MCP section %s is missing an accessible heading label", anchor)
		}
	}
	if strings.Count(body, `class="code-block`) != 3 || strings.Count(body, `class="copy-btn"`) != 4 {
		t.Fatal("MCP help page must provide copy controls for the endpoint and all three client snippets")
	}
	for _, want := range []string{"https://example.test/api/v1/server/mcp", "MCP_TOKEN", "tools/list", "orgs.zones.list", "publish the returned DNS TXT challenge"} {
		if !strings.Contains(body, want) {
			t.Errorf("MCP help page omits %q", want)
		}
	}

	api := ts.do(t, http.MethodGet, ts.base+"/server/help/mcp", nil)
	if api.Code != http.StatusOK {
		t.Fatalf("GET MCP help API status = %d, want %d", api.Code, http.StatusOK)
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Enabled bool     `json:"enabled"`
			URL     string   `json:"url"`
			Aliases []string `json:"aliases"`
			Auth    struct {
				Scheme string `json:"scheme"`
			} `json:"auth"`
			Tools   []mcpHelpTool `json:"tools"`
			Project string        `json:"project"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode MCP help API response: %v", err)
	}
	if !envelope.OK || !envelope.Data.Enabled || envelope.Data.URL != "https://example.test/api/v1/server/mcp" || len(envelope.Data.Aliases) != 2 || envelope.Data.Auth.Scheme != "Bearer" || envelope.Data.Project == "" {
		t.Fatalf("MCP help API data is incomplete: %+v", envelope.Data)
	}
	found := false
	for _, tool := range envelope.Data.Tools {
		if tool.Name == "orgs.zones.list" {
			found = true
		}
	}
	if !found {
		t.Fatal("MCP help API tools omit the live orgs.zones.list operation")
	}
}

func TestHelpAPIUsesResolvedRequestLanguage(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.I18n.Enabled = true

	api := ts.do(t, http.MethodGet, ts.base+"/server/help?lang=fr", nil)
	if api.Code != http.StatusOK {
		t.Fatalf("GET French Help API status = %d, want %d", api.Code, http.StatusOK)
	}
	var envelope struct {
		Data helpResponse `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode French Help API response: %v", err)
	}
	if !strings.Contains(envelope.Data.Content, "Consultez le point de terminaison") {
		t.Fatalf("Help API content did not use the resolved French language: %q", envelope.Data.Content)
	}
}

func TestPrivacyAPIReflectsConfigurationAndCCPAState(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Privacy.Data.Sold = true
	ts.handler.config.Server.Privacy.Data.Sharing = []config.SharingCondition{{
		Condition: "analytics",
		When:      "consent is granted",
		Data:      "page views",
	}}
	ts.handler.config.Server.Privacy.ThirdParty.Services = []config.ThirdPartyService{{
		Name: "GeoIP provider", Purpose: "Geolocation", DataSent: "IP address", PolicyURL: "https://example.test/privacy",
	}}

	api := ts.do(t, http.MethodGet, ts.base+"/server/privacy", nil, &http.Cookie{Name: "ccpa_opt_out", Value: "true"})
	if api.Code != http.StatusOK {
		t.Fatalf("GET Privacy API status = %d, want %d", api.Code, http.StatusOK)
	}
	var envelope struct {
		OK   bool            `json:"ok"`
		Data privacyResponse `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode Privacy API response: %v", err)
	}
	if !envelope.OK || !envelope.Data.Summary.DataSold || envelope.Data.CCPA == nil || !envelope.Data.CCPA.UserOptedOut {
		t.Fatalf("Privacy API data = %+v, want sold and opted-out state", envelope.Data)
	}
	if got := envelope.Data.Data.Sharing; len(got) != 1 || got[0].Condition != "analytics" {
		t.Fatalf("privacy sharing = %+v, want the configured analytics condition", got)
	}
	if got := envelope.Data.ThirdParty.Services; len(got) != 1 || got[0].Name != "GeoIP provider" || got[0].DataSent != "IP address" {
		t.Fatalf("privacy third-party services = %+v, want configured service details", got)
	}
	if !strings.Contains(envelope.Data.Content.DataUsage, "Third-party sharing") {
		t.Fatalf("sold data usage content did not select the sold variant: %q", envelope.Data.Content.DataUsage)
	}

	ts.handler.config.Server.Privacy.Data.Sold = false
	api = ts.do(t, http.MethodGet, ts.base+"/server/privacy", nil)
	envelope.Data.CCPA = nil
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode not-sold Privacy API response: %v", err)
	}
	if envelope.Data.CCPA != nil || envelope.Data.Summary.DataSold || !strings.Contains(envelope.Data.Content.DataUsage, "NEVER") {
		t.Fatalf("not-sold Privacy API data = %+v", envelope.Data)
	}
	ts.handler.config.Server.Privacy.Data.Sold = true
	api = ts.do(t, http.MethodGet, ts.base+"/server/privacy?lang=fr", nil)
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode French Privacy API response: %v", err)
	}
	if !strings.Contains(envelope.Data.Content.DataUsage, "Vos données peuvent être utilisées") {
		t.Fatalf("Privacy API content did not use the resolved French language: %q", envelope.Data.Content.DataUsage)
	}
}

func TestTrackingTagsAndScriptRequireConsentAndClearnet(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Tracking = config.Tracking{Type: "matomo", ID: "4", URL: "https://analytics.example.test"}
	consent := &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"analytics":true}`)}

	withoutConsent := ts.do(t, http.MethodGet, "/server/tracking.js", nil)
	if withoutConsent.Code != http.StatusNotFound {
		t.Fatalf("tracking script without consent = %d, want 404", withoutConsent.Code)
	}
	page := ts.do(t, http.MethodGet, "/server/about", nil, consent)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `src="/server/tracking.js"`) {
		t.Fatalf("consented page tracking markup = %d: %s", page.Code, page.Body.String())
	}
	script := ts.do(t, http.MethodGet, "/server/tracking.js", nil, consent)
	if script.Code != http.StatusOK || script.Header().Get("Content-Type") != "application/javascript; charset=utf-8" || script.Header().Get("Cache-Control") != "no-cache" || !strings.Contains(script.Body.String(), "matomo.js") {
		t.Fatalf("consented tracking script = %d %q: %s", script.Code, script.Header(), script.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil)
	req.AddCookie(consent)
	req.Header.Set("Sec-GPC", "1")
	rec := httptest.NewRecorder()
	ts.handler.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("tracking script under GPC = %d, want 404", rec.Code)
	}
	ts.handler.resolveOrigin = func(*http.Request) (string, string) { return "http", "http://testexample.onion" }
	rec = httptest.NewRecorder()
	ts.handler.Web().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("tracking script on Tor = %d, want 404", rec.Code)
	}
}

func TestPrivacyPageAndAPIExposeConfiguredAnalyticsProvider(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Tracking = config.Tracking{Type: "plausible", ID: "example.test"}
	page := ts.do(t, http.MethodGet, "/server/privacy", nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Plausible Analytics") || !strings.Contains(page.Body.String(), "plausible.io/data-policy") || !strings.Contains(page.Body.String(), `class="table-wrapper"`) {
		t.Fatalf("privacy page tracking disclosure = %d: %s", page.Code, page.Body.String())
	}
	api := ts.do(t, http.MethodGet, ts.base+"/server/privacy", nil)
	var envelope struct {
		Data privacyResponse `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode privacy tracking API: %v", err)
	}
	if api.Code != http.StatusOK || !envelope.Data.Tracking.Enabled || envelope.Data.Tracking.Type != "plausible" || envelope.Data.Tracking.TypeName != "Plausible Analytics" || len(envelope.Data.ThirdParty.Services) != 1 || envelope.Data.ThirdParty.Services[0].Name != "Plausible Analytics" {
		t.Fatalf("privacy API tracking disclosure = %+v", envelope.Data)
	}
}

func TestPrivacyPageUsesConfiguredFactsAndOffersConsentControls(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Privacy.Data.Sold = true
	ts.handler.config.Server.Privacy.Data.Sharing = []config.SharingCondition{{
		Condition: "support", When: "when requested", Data: "account identifier",
	}}
	ts.handler.config.Server.Privacy.Retention.Period = "Retain for 30 days after deletion."
	ts.handler.config.Server.Privacy.ThirdParty.Services = []config.ThirdPartyService{{
		Name: "Mail provider", Purpose: "Email delivery", DataSent: "email address",
	}}

	page := ts.do(t, http.MethodGet, "/server/privacy", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET /server/privacy status = %d, want %d: %s", page.Code, http.StatusOK, page.Body.String())
	}
	for _, want := range []string{
		"We respect your privacy", "Summary", "Data We Collect", "How We Use Your Data", "Data Security", "without TLS", "Your Rights", "when requested", "Retain for 30 days after deletion.",
		"Required for the site to function: the owner cookie", "Remember your settings, such as theme, language, and interface preferences.",
		"Email address (for account recovery and notifications)", "Password (stored securely hashed, never in plain text)", "Third-party sharing:",
		"Mail provider", `action="/server/ccpa"`, `action="/server/consent"`,
		`name="csrf_token"`, "Do Not Sell or Share My Personal Information",
	} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("Privacy page omits %q", want)
		}
	}
	if strings.Contains(page.Body.String(), `href="/server/contact"`) {
		t.Fatal("Privacy page exposed the public contact form")
	}
	ts.handler.config.Server.Branding.Content = map[string]config.BrandingContent{
		"privacy": {Format: "md", Body: config.LocalizedBody{Text: "Operator privacy extension", Present: true}},
	}
	page = ts.do(t, http.MethodGet, "/server/privacy", nil)
	body := page.Body.String()
	rightsIndex := strings.Index(body, "id=\"your-rights\"")
	operatorIndex := strings.Index(body, "Operator privacy extension")
	contactIndex := strings.Index(body, "id=\"privacy-contact\"")
	if rightsIndex < 0 || rightsIndex >= operatorIndex || operatorIndex >= contactIndex {
		t.Fatalf("privacy extension is not between rights/consent and contact: %s", body)
	}
	api := ts.do(t, http.MethodGet, ts.base+"/server/privacy", nil)
	var envelope struct {
		Data privacyResponse `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode privacy API extension: %v", err)
	}
	if api.Code != http.StatusOK || !strings.Contains(envelope.Data.Extension, "Operator privacy extension") || strings.Contains(envelope.Data.Extension, "<script") {
		t.Fatalf("privacy API extension is not sanitized HTML: status=%d extension=%q", api.Code, envelope.Data.Extension)
	}
	ts.handler.config.Server.Privacy.Data.Sold = false
	page = ts.do(t, http.MethodGet, "/server/privacy", nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Your data is NEVER:") || strings.Contains(page.Body.String(), "Third-party sharing:") {
		t.Fatalf("not-sold privacy page did not use the built-in no-sale content: status=%d body=%s", page.Code, page.Body.String())
	}
}

func TestPrivacyConsentAndCCPAFormsPersistChoices(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Privacy.Data.Sold = true
	ts.handler.config.Server.Privacy.Cookies.PreferencesEnabled = true
	ts.handler.config.Server.Privacy.Cookies.AnalyticsEnabled = true

	consent := ts.do(t, http.MethodPost, "/server/consent", url.Values{
		"choice": {"save"}, "consent_preferences": {"on"},
	})
	if consent.Code != http.StatusSeeOther {
		t.Fatalf("POST /server/consent status = %d, want %d", consent.Code, http.StatusSeeOther)
	}
	var consentCookie *http.Cookie
	for _, cookie := range consent.Result().Cookies() {
		if cookie.Name == "cookie_consent" {
			consentCookie = cookie
		}
	}
	if consentCookie == nil {
		t.Fatal("POST /server/consent did not set cookie_consent")
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(consentCookie)
	state := readPrivacyConsent(request)
	if !state.Essential || !state.Preferences || state.Analytics {
		t.Fatalf("saved consent state = %+v, want essential and preferences only", state)
	}

	optOut := ts.do(t, http.MethodPost, "/server/ccpa", url.Values{"choice": {"opt-out"}})
	if optOut.Code != http.StatusSeeOther {
		t.Fatalf("POST /server/ccpa status = %d, want %d", optOut.Code, http.StatusSeeOther)
	}
	for _, cookie := range optOut.Result().Cookies() {
		if cookie.Name == "ccpa_opt_out" && cookie.Value == "true" {
			return
		}
	}
	t.Fatal("POST /server/ccpa did not set ccpa_opt_out")
}

func TestDisabledCookieCategoryIgnoresSubmissionAndPreservesStoredChoice(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Privacy.Cookies.PreferencesEnabled = false
	ts.handler.config.Server.Privacy.Cookies.AnalyticsEnabled = true
	prior := httptest.NewRequest(http.MethodGet, "/", nil)
	prior.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)})
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(url.Values{
		"choice": {"save"}, "consent_preferences": {"off"}, "consent_analytics": {"on"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range prior.Cookies() {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	var saved *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "cookie_consent" {
			saved = cookie
		}
	}
	if saved == nil {
		t.Fatal("consent save did not persist cookie_consent")
	}
	check := httptest.NewRequest(http.MethodGet, "/", nil)
	check.AddCookie(saved)
	state := readPrivacyConsent(check)
	if !state.Preferences || !state.Analytics {
		t.Fatalf("saved consent state = %+v, want disabled preference choice preserved and analytics updated", state)
	}

	preferenceRequest := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(url.Values{"theme": {"light"}}.Encode()))
	preferenceRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	preferenceRequest.AddCookie(saved)
	preferenceResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(preferenceResponse, preferenceRequest)
	for _, cookie := range preferenceResponse.Result().Cookies() {
		if cookie.Name == "theme" && cookie.Value == "light" {
			t.Fatal("disabled preference category accepted a submitted theme cookie")
		}
	}
}

func TestGlobalPrivacyControlPreventsConsentOptIn(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Privacy.Cookies.PreferencesEnabled = true
	ts.handler.config.Server.Privacy.Cookies.AnalyticsEnabled = true
	var audit []PrivacyAuditRecord
	ts.handler.privacyAudit = func(_ context.Context, record PrivacyAuditRecord) error {
		audit = append(audit, record)
		return nil
	}
	req := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(url.Values{
		"choice": {"accept"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-GPC", "1")
	rec := httptest.NewRecorder()
	ts.mux.ServeHTTP(rec, req)

	var consentCookie, optOutCookie *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		switch cookie.Name {
		case "cookie_consent":
			consentCookie = cookie
		case "ccpa_opt_out":
			optOutCookie = cookie
		}
	}
	if consentCookie == nil || optOutCookie == nil || optOutCookie.Value != "true" {
		t.Fatalf("GPC response cookies = %+v, want essential consent and CCPA opt-out", rec.Result().Cookies())
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(consentCookie)
	state := readPrivacyConsent(request)
	if !state.Essential || state.Preferences || state.Analytics {
		t.Fatalf("GPC consent state = %+v, want essential only", state)
	}
	if len(audit) != 2 || audit[0].Event != "compliance.gpc_honored" || audit[1].Event != "compliance.consent_updated" {
		t.Fatalf("GPC audit events = %+v, want GPC honored followed by consent updated", audit)
	}
	if audit[0].ActorType != "anonymous" || audit[0].ActorID != "" || audit[0].Details["signal"] != "sec_gpc" {
		t.Fatalf("GPC audit actor/details = %+v, want anonymous Sec-GPC event", audit[0])
	}
}

func TestGlobalPrivacyControlBlocksPreferenceCookies(t *testing.T) {
	ts := newTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(url.Values{
		"theme": {"light"}, "lang": {"fr"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-GPC", "1")
	rec := httptest.NewRecorder()
	ts.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /server/preferences with GPC status = %d, want %d", rec.Code, http.StatusSeeOther)
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "theme" || cookie.Name == ts.handler.config.Server.I18n.CookieName {
			t.Errorf("GPC response set optional preference cookie %q", cookie.Name)
		}
	}

	req = httptest.NewRequest(http.MethodGet, "/server/preferences?lang=de", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-GPC", "1")
	rec = httptest.NewRecorder()
	ts.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Global Privacy Control wurde erkannt.") || strings.Contains(rec.Body.String(), "Global Privacy Control was detected") {
		t.Fatalf("preferences page did not show the GPC notice: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPreferencesGPCForcesCCPAOptOut(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Privacy.Data.Sold = true
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(url.Values{
		"consent_form": {"1"}, "consent_preferences": {"on"}, "consent_analytics": {"on"}, "theme": {"dark"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-GPC", "1")
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("preferences GPC status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	var optOut bool
	for _, cookie := range response.Result().Cookies() {
		switch cookie.Name {
		case "ccpa_opt_out":
			optOut = cookie.Value == "true"
		case "theme":
			t.Error("GPC response set the optional theme preference")
		case "cookie_consent":
			request.AddCookie(cookie)
		}
	}
	if !optOut {
		t.Fatal("GPC response did not persist CCPA opt-out")
	}
	state := readPrivacyConsent(request)
	if state.Preferences || state.Analytics {
		t.Fatalf("GPC consent state = %+v, want optional categories disabled", state)
	}
}

func TestDNTIsOptInPrivacySignalWithoutCCPAOptOut(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Web.Headers.HonorDNT = true
	ts.handler.config.Server.Privacy.Data.Sold = true
	var audit []PrivacyAuditRecord
	ts.handler.privacyAudit = func(_ context.Context, record PrivacyAuditRecord) error {
		audit = append(audit, record)
		return nil
	}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(url.Values{
		"consent_form": {"1"}, "consent_preferences": {"on"}, "consent_analytics": {"on"}, "theme": {"dark"}, "ccpa_opt_out": {"off"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("DNT", "1")
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("DNT preference update status=%d body=%s", response.Code, response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" || cookie.Name == ts.handler.config.Server.I18n.CookieName {
			t.Errorf("DNT response set optional preference cookie %q", cookie.Name)
		}
		if cookie.Name == "ccpa_opt_out" && cookie.Value == "true" {
			t.Error("DNT incorrectly opted out of data sale or sharing")
		}
	}
	if len(audit) == 0 || audit[0].Event != "compliance.gpc_honored" || audit[0].Details["signal"] != "dnt" {
		t.Fatalf("DNT audit records=%+v, want a dnt signal record", audit)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/preferences?lang=de", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("DNT", "1")
	response = httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Do Not Track wurde erkannt.") || strings.Contains(response.Body.String(), "Do Not Track was detected") {
		t.Fatalf("preferences page did not show the translated DNT notice: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestConsentBannerLocalizesDNTNotice(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Web.Headers.HonorDNT = true
	ts.handler.config.Server.Privacy.Consent.ShowUntilAcknowledged = true
	request := httptest.NewRequest(http.MethodGet, "/server/about?lang=de", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("DNT", "1")
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Do Not Track wurde erkannt.") || strings.Contains(response.Body.String(), "Do Not Track was detected") {
		t.Fatalf("consent banner did not show the translated DNT notice: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPreferencesConsentGateAndReset(t *testing.T) {
	ts := newTestServer(t)
	denied := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(url.Values{"theme": {"light"}, "lang": {"fr"}}.Encode()))
	denied.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	deniedResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(deniedResponse, denied)
	if deniedResponse.Code != http.StatusSeeOther || !strings.Contains(deniedResponse.Header().Get("Location"), "consent_required=1") {
		t.Fatalf("save without consent status=%d location=%q", deniedResponse.Code, deniedResponse.Header().Get("Location"))
	}
	for _, cookie := range deniedResponse.Result().Cookies() {
		if cookie.Name == "theme" || cookie.Name == ts.handler.config.Server.I18n.CookieName {
			t.Fatalf("preference without consent set %q", cookie.Name)
		}
	}

	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(url.Values{
		"consent_form": {"1"}, "consent_preferences": {"on"}, "theme": {"light"}, "lang": {"fr"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	ts.mux.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("save preferences status = %d, want %d", recorder.Code, http.StatusSeeOther)
	}
	var themeCookie, languageCookie, consentCookie *http.Cookie
	for _, cookie := range recorder.Result().Cookies() {
		switch cookie.Name {
		case "theme":
			themeCookie = cookie
		case ts.handler.config.Server.I18n.CookieName:
			languageCookie = cookie
		case "cookie_consent":
			consentCookie = cookie
		}
	}
	if themeCookie == nil || languageCookie == nil || consentCookie == nil || themeCookie.HttpOnly || languageCookie.HttpOnly {
		t.Fatalf("preference save cookies = theme:%+v language:%+v consent:%+v", themeCookie, languageCookie, consentCookie)
	}

	csrf := httptest.NewRecorder()
	csrfRequest := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	csrfToken := ts.handler.csrfToken(csrf, csrfRequest)
	resetValues := url.Values{"csrf_token": {csrfToken}, "action": {"reset"}}
	resetRequest := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(resetValues.Encode()))
	resetRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resetRequest.AddCookie(csrf.Result().Cookies()[0])
	resetRequest.AddCookie(themeCookie)
	resetRequest.AddCookie(languageCookie)
	resetRequest.AddCookie(consentCookie)
	resetRequest.AddCookie(&http.Cookie{Name: "redxt_pref_sort", Value: "name"})
	resetRequest.AddCookie(&http.Cookie{Name: dismissedAnnouncementsCookie, Value: "maintenance"})
	resetRequest.AddCookie(&http.Cookie{Name: "admin_theme", Value: "light", Path: ts.handler.config.AdminBasePath()})
	for _, cookie := range []*http.Cookie{
		{Name: ts.handler.SessionCookieName(), Value: "user-session"},
		{Name: ts.handler.config.Server.Session.Admin.CookieName, Value: "admin-session"},
		{Name: partialSessionCookieName, Value: "partial-session"},
		{Name: tokenViewCookieName, Value: "token-view"},
		{Name: userAgentTokenViewCookieName, Value: "user-agent-view"},
		{Name: "redxt_admin_recovery_view", Value: "recovery-view", Path: ts.handler.config.AdminBasePath()},
		{Name: "redxt_admin_profile_token_view", Value: "profile-view", Path: ts.handler.config.AdminBasePath()},
		{Name: "owner_token", Value: "owner-token"},
	} {
		resetRequest.AddCookie(cookie)
	}
	resetResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(resetResponse, resetRequest)
	if resetResponse.Code != http.StatusSeeOther || resetResponse.Header().Get("Clear-Site-Data") != `"storage"` || resetResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("reset response status=%d headers=%v", resetResponse.Code, resetResponse.Header())
	}
	deleted := map[string]bool{}
	for _, cookie := range resetResponse.Result().Cookies() {
		if cookie.MaxAge < 0 {
			deleted[cookie.Name] = true
		}
		if cookie.Name == "admin_theme" && (cookie.Path != ts.handler.config.AdminBasePath() || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode) {
			t.Errorf("admin theme deletion attributes = %+v", cookie)
		}
		if cookie.Name == middleware.DefaultCSRFCookie && cookie.MaxAge < 0 {
			t.Fatal("reset deleted the CSRF cookie")
		}
	}
	for _, name := range []string{"theme", ts.handler.config.Server.I18n.CookieName, "cookie_consent", "ccpa_opt_out", "redxt_build", dismissedAnnouncementsCookie, "admin_theme"} {
		if !deleted[name] {
			t.Errorf("reset did not delete %q", name)
		}
	}
	if !deleted["redxt_pref_sort"] {
		t.Fatal("reset did not delete the app-specific preference cookie")
	}
	for _, name := range []string{
		ts.handler.SessionCookieName(), ts.handler.config.Server.Session.Admin.CookieName,
		partialSessionCookieName, middleware.DefaultCSRFCookie, tokenViewCookieName,
		userAgentTokenViewCookieName, "redxt_admin_recovery_view",
		"redxt_admin_profile_token_view", "owner_token",
	} {
		if deleted[name] {
			t.Errorf("reset deleted credential cookie %q", name)
		}
	}
}

func TestHelpPageIncludesOnlyLiveOverlayAddresses(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.SetOverlayAddresses(func() (string, string) {
		return "liveexampleonion.onion", "liveexample.b32.i2p"
	})

	page := ts.do(t, http.MethodGet, "/server/help", nil)
	for _, want := range []string{"id=\"tor-access\"", "liveexampleonion.onion", "id=\"i2p-access\"", "liveexample.b32.i2p"} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("Help page omits active overlay detail %q", want)
		}
	}

	api := ts.do(t, http.MethodGet, ts.base+"/server/help", nil)
	var envelope struct {
		Data helpResponse `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode Help API response: %v", err)
	}
	for _, want := range []string{"liveexampleonion.onion", "liveexample.b32.i2p"} {
		if !strings.Contains(envelope.Data.Content, want) {
			t.Errorf("Help API omits active overlay detail %q", want)
		}
	}
}

func TestFooterOverlayAddressesUseSingleLineScrollingClasses(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Tor.PublishAddress = true
	ts.handler.config.Server.I2P.Enabled = true
	ts.handler.config.Server.I2P.PublishAddress = true
	ts.handler.SetOverlayAddresses(func() (string, string) {
		return "liveexampleonion.onion", "liveexample.b32.i2p"
	})

	page := ts.do(t, http.MethodGet, "/server/about", nil)
	for _, addressClass := range []string{`class="onion-address"`, `class="i2p-address"`} {
		if !strings.Contains(page.Body.String(), addressClass) {
			t.Errorf("footer omits overlay address class %q", addressClass)
		}
	}
	for _, wrappingClass := range []string{`class="onion-address long-string"`, `class="i2p-address long-string"`} {
		if strings.Contains(page.Body.String(), wrappingClass) {
			t.Errorf("footer overlay address uses wrapping class %q", wrappingClass)
		}
	}
}

func TestFooterHidesI2PAddressWhenExposureIsDisabled(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.I2P.Enabled = true
	ts.handler.config.Server.I2P.PublishAddress = false
	ts.handler.SetOverlayAddresses(func() (string, string) {
		return "", "liveexample.b32.i2p"
	})

	page := ts.do(t, http.MethodGet, "/server/about", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET /server/about status = %d, want %d", page.Code, http.StatusOK)
	}
	if strings.Contains(page.Body.String(), "liveexample.b32.i2p") || strings.Contains(page.Body.String(), `class="footer-i2p"`) {
		t.Fatal("footer exposed the I2P address while i2p.publish_address is false")
	}
}
