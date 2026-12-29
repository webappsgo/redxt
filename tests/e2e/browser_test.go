//go:build e2e

package e2e

import (
	"context"
	_ "embed"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	cdppage "github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// axeSource is the unmodified upstream axe-core 4.14.1 distribution.
// Its npm archive SHA-512 SRI is recorded in the package metadata:
// sha512-FHfa+lmNjQZfJz1q8wKqIDwC6DExcHt/pkjNQb09a3NPjCKg2rhu5qb2S4r76ASyFNNtuFooJpZe37OgudVGtQ==.
// The upstream Mozilla Public License 2.0 text is vendored beside the script.
//
//go:embed vendor/axe.min.js
var axeSource string

func TestComponentGallerySizesMatchTokens(t *testing.T) {
	base, token := testServerWithDebug(t)
	ctx := newBrowserCtxWithTimeout(t, 90*time.Second)
	var consoleIssues []string
	chromedp.ListenTarget(ctx, func(event interface{}) {
		switch value := event.(type) {
		case *runtime.EventConsoleAPICalled:
			if value.Type == runtime.APITypeError || value.Type == runtime.APITypeWarning {
				consoleIssues = append(consoleIssues, "console "+string(value.Type))
			}
		case *runtime.EventExceptionThrown:
			consoleIssues = append(consoleIssues, "uncaught browser exception")
		}
	})
	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{
		"Authorization": "Bearer " + token,
	})); err != nil {
		t.Fatalf("set gallery authorization header: %v", err)
	}

	type violation struct {
		ID      string   `json:"id"`
		Impact  string   `json:"impact"`
		Help    string   `json:"help"`
		Targets []string `json:"targets"`
	}
	var violations []violation
	if err := chromedp.Run(ctx,
		chromedp.EmulateViewport(320, 900),
		chromedp.Navigate(base+"/debug/components"),
		chromedp.WaitReady("body"),
		chromedp.Evaluate(axeSource, nil),
	); err != nil {
		t.Fatalf("open component gallery: %v", err)
	}
	evaluatePromise := func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(async () => {
		const violations = [];
		for (const section of document.querySelectorAll('[data-theme]')) {
			const result = await axe.run(section, {runOnly: {type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']}});
			violations.push(...result.violations.map(item => ({
				id: item.id, impact: item.impact, help: item.help,
				targets: item.nodes.map(node => node.target.join(' '))
			})));
		}
		return violations;
	})()`, &violations, evaluatePromise)); err != nil {
		t.Fatalf("scan component gallery accessibility: %v", err)
	}
	for _, item := range violations {
		t.Errorf("gallery axe %s impact=%s: %s (%s)", item.ID, item.Impact, item.Help, strings.Join(item.Targets, ", "))
	}
	var galleryOverflow bool
	if err := chromedp.Run(ctx, chromedp.Evaluate("document.documentElement.scrollWidth > window.innerWidth", &galleryOverflow)); err != nil {
		t.Fatalf("check mobile gallery width: %v", err)
	}
	if galleryOverflow {
		t.Error("component gallery overflows the 320px viewport")
	}

	for _, viewport := range []int64{320, 1280} {
		if viewport != 320 {
			if err := chromedp.Run(ctx, chromedp.EmulateViewport(viewport, 900)); err != nil {
				t.Fatalf("set gallery viewport %dpx: %v", viewport, err)
			}
		}
		var result struct {
			Missing []string `json:"missing"`
			Wrong   []string `json:"wrong"`
		}
		if err := chromedp.Run(ctx,
			chromedp.Evaluate(`(() => {
				const specs = [
					['.btn-sm', '--size-sm', 44], ['.btn-lg', '--size-lg', 52], ['.btn-xl', '--size-xl', 60],
					['.input-sm', '--size-sm', 44], ['.input-lg', '--size-lg', 52],
					['.toggle-sm .toggle-track', '--size-sm', 32], ['.toggle-lg .toggle-track', '--size-lg', 52],
					['.tile-sm', '--size-sm', 44], ['.tile-lg', '--size-lg', 52], ['.tile-xl', '--size-xl', 60],
					['.badge-sm', null, 0], ['.badge-lg', null, 0],
					['.icon:not(.icon-sm):not(.icon-lg):not(.icon-xl)', '--icon-md', 20],
					['.icon-sm', '--icon-sm', 16],
					['.icon-lg', '--icon-lg', 24], ['.icon-xl', '--icon-xl', 32]
				];
				const missing = [], wrong = [];
				for (const [selector, token, expectedMobile] of specs) {
					const elements = [...document.querySelectorAll(selector)].filter(el => el.getClientRects().length);
					if (!elements.length) { missing.push(selector); continue; }
					for (const el of elements) {
						const rect = el.getBoundingClientRect();
						const style = getComputedStyle(el);
						if (token) {
							const value = parseFloat(getComputedStyle(document.documentElement).getPropertyValue(token));
							const expected = window.innerWidth < 768 && expectedMobile ? expectedMobile : value * 16;
							const actual = selector.startsWith('.icon-') ? rect.width : rect.height;
							if (actual + 1 < expected) wrong.push(selector + ': ' + actual + 'px, expected at least ' + expected + 'px');
						}
						if (selector.startsWith('.badge-') && parseFloat(style.minHeight) < 24) wrong.push(selector + ': min-height ' + style.minHeight);
					}
				}
				return {missing, wrong};
			})()`, &result),
		); err != nil {
			t.Fatalf("inspect component gallery at %dpx: %v", viewport, err)
		}
		if len(result.Missing) > 0 || len(result.Wrong) > 0 {
			t.Errorf("component gallery at %dpx: missing %v; incorrect dimensions %v", viewport, result.Missing, result.Wrong)
		}
	}
	if len(consoleIssues) != 0 {
		t.Errorf("component gallery produced %d console warning/error or uncaught exception(s)", len(consoleIssues))
	}
}

// chromeAvailable reports whether a headless-Chromium-capable binary is
// on PATH. Tiers 2 and 3 (browser rendering, JS on/off, console errors)
// require an actual browser engine; when none is present the tests
// skip with an explicit reason instead of failing the whole suite, so
// tests/e2e.sh stays usable on hosts without Chromium installed.
func chromeAvailable(t *testing.T) {
	t.Helper()
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"} {
		if _, err := exec.LookPath(name); err == nil {
			return
		}
	}
	t.Skip("no headless-Chromium binary on PATH — install chromium to run browser tiers")
}

// newBrowserCtx starts a headless Chrome context with a bounded
// lifetime so a hung page never stalls the suite.
func newBrowserCtx(t *testing.T) context.Context {
	return newBrowserCtxWithTimeout(t, 20*time.Second)
}

func newBrowserCtxWithTimeout(t *testing.T, timeout time.Duration) context.Context {
	t.Helper()
	chromeAvailable(t)

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-crashpad", true),
		chromedp.Flag("disable-crash-reporter", true),
		chromedp.Flag("disable-breakpad", true),
		chromedp.Flag("no-sandbox", true),
	)
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	t.Cleanup(cancelAlloc)

	ctx, cancel := chromedp.NewContext(allocCtx)
	t.Cleanup(cancel)

	ctx, timeoutCancel := context.WithTimeout(ctx, timeout)
	t.Cleanup(timeoutCancel)

	return ctx
}

func TestOrdinaryTabRemovesPriorServiceWorkerAndAppCaches(t *testing.T) {
	base := testServer(t)
	ctx := newBrowserCtxWithTimeout(t, 45*time.Second)
	var seeded bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(base+"/sw.js"),
		chromedp.Evaluate(`(async () => {
			const registration = await navigator.serviceWorker.register('/sw.js', {scope: '/', updateViaCache: 'none'});
			await navigator.serviceWorker.ready;
			const old = await caches.open('redxt-cache-previous-build');
			await old.put('/previous-build', new Response('old'));
			const unrelated = await caches.open('unrelated-application-cache');
			await unrelated.put('/keep', new Response('keep'));
			return registration.scope === new URL('/', location.href).href;
		})()`, &seeded, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("install prior worker and caches: %v", err)
	}
	if !seeded {
		t.Fatal("prior worker did not register at the application root")
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/auth/login"), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("open ordinary browser tab: %v", err)
	}
	var result struct {
		Registrations int      `json:"registrations"`
		AppCaches     []string `json:"app_caches"`
		Unrelated     bool     `json:"unrelated_cache"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(async () => {
		const deadline = Date.now() + 10000;
		while (Date.now() < deadline) {
			const registrations = await navigator.serviceWorker.getRegistrations();
			const appRegistrations = registrations.filter(item => item.scope === new URL('/', location.href).href);
			const names = await caches.keys();
			const appCaches = names.filter(name => name.startsWith('redxt-'));
			if (appRegistrations.length === 0 && appCaches.length === 0) {
				return {registrations: 0, app_caches: [], unrelated_cache: names.includes('unrelated-application-cache')};
			}
			await new Promise(resolve => setTimeout(resolve, 50));
		}
		return {
			registrations: (await navigator.serviceWorker.getRegistrations()).filter(item => item.scope === new URL('/', location.href).href).length,
			app_caches: (await caches.keys()).filter(name => name.startsWith('redxt-')),
			unrelated_cache: (await caches.keys()).includes('unrelated-application-cache')
		};
	})()`, &result, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		t.Fatalf("wait for ordinary-tab worker cleanup: %v", err)
	}
	if result.Registrations != 0 || len(result.AppCaches) != 0 || !result.Unrelated {
		t.Fatalf("ordinary-tab cleanup = %+v, want app worker/caches removed and unrelated cache retained", result)
	}
}

// TestHomeRendersWithJavaScriptDisabled covers Tier 2: every feature
// must work without JavaScript, per PART 16.
func TestHomeRendersWithJavaScriptDisabled(t *testing.T) {
	base := testServer(t)
	ctx := newBrowserCtx(t)
	navigations := make(chan string, 8)
	var eventMu sync.Mutex
	var loginFormPosted bool
	var loginResponseStatus int64
	chromedp.ListenTarget(ctx, func(event interface{}) {
		switch value := event.(type) {
		case *cdppage.EventFrameNavigated:
			if value.Frame.ParentID == "" {
				select {
				case navigations <- value.Frame.URL:
				default:
				}
			}
		case *network.EventRequestWillBeSent:
			if value.Request.Method == http.MethodPost && strings.HasSuffix(value.Request.URL, "/server/auth/login") {
				eventMu.Lock()
				loginFormPosted = true
				eventMu.Unlock()
			}
		case *network.EventResponseReceived:
			if strings.HasSuffix(value.Response.URL, "/server/auth/login") {
				eventMu.Lock()
				loginResponseStatus = value.Response.Status
				eventMu.Unlock()
			}
		}
	})

	var html string
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":true}`)
	if err := chromedp.Run(ctx,
		network.Enable(),
		network.SetCookie("cookie_consent", consent).WithURL(base),
		emulation.SetScriptExecutionDisabled(true),
		chromedp.Navigate(base+"/"),
		chromedp.OuterHTML("html", &html),
	); err != nil {
		t.Fatalf("chromedp.Run() error = %v", err)
	}
	if !strings.Contains(html, `id="homepage-action-login"`) {
		t.Fatal("server-rendered home page is missing its native sign-in link")
	}
	for len(navigations) > 0 {
		<-navigations
	}
	if err := chromedp.Run(ctx, chromedp.Click(`#homepage-action-login`)); err != nil {
		t.Fatalf("click native sign-in link with JavaScript disabled: %v", err)
	}
	for {
		select {
		case next := <-navigations:
			if strings.HasSuffix(next, "/server/auth/login") {
				goto loginPageNavigated
			}
		case <-ctx.Done():
			t.Fatalf("wait for native sign-in navigation: %v", ctx.Err())
		}
	}

loginPageNavigated:
	var location string
	if err := chromedp.Run(ctx, chromedp.Location(&location), chromedp.OuterHTML("html", &html)); err != nil {
		t.Fatalf("read sign-in page after native navigation: %v", err)
	}
	if !strings.HasSuffix(location, "/server/auth/login") || !strings.Contains(html, `name="identifier"`) {
		t.Fatalf("native navigation with JavaScript disabled reached %q without the sign-in form", location)
	}

	if err := chromedp.Run(ctx,
		chromedp.SendKeys(`input[name="identifier"]`, "missing-account"),
		chromedp.SendKeys(`input[name="password"]`, "invalid-password"),
	); err != nil {
		t.Fatalf("prepare login form with JavaScript disabled: %v", err)
	}
	for len(navigations) > 0 {
		<-navigations
	}
	if err := chromedp.Run(ctx, chromedp.Click(`form[action="/server/auth/login"] button[type="submit"]`)); err != nil {
		t.Fatalf("submit login form with JavaScript disabled: %v", err)
	}
	for {
		select {
		case next := <-navigations:
			if strings.HasSuffix(next, "/server/auth/login") {
				goto loginNavigated
			}
		case <-ctx.Done():
			t.Fatalf("wait for native login form response: %v", ctx.Err())
		}
	}

loginNavigated:
	if err := chromedp.Run(ctx, chromedp.OuterHTML("html", &html)); err != nil {
		t.Fatalf("read sign-in page after rejected credentials: %v", err)
	}
	if !strings.Contains(html, `name="identifier"`) {
		t.Fatal("rejected credentials did not return the server-rendered sign-in form")
	}
	eventMu.Lock()
	posted, status := loginFormPosted, loginResponseStatus
	eventMu.Unlock()
	if !posted || status != http.StatusUnauthorized {
		t.Fatalf("native login form request posted=%t response status=%d, want POST and 401", posted, status)
	}
}

// TestHomeHasNoConsoleErrors covers Tier 3: the fully-JS-enabled
// browser render must produce zero console errors on the universal
// pages.
func TestHomeHasNoConsoleErrors(t *testing.T) {
	base := testServer(t)
	ctx := newBrowserCtx(t)

	var consoleErrors []string
	chromedp.ListenTarget(ctx, func(ev interface{}) {
		if e, ok := ev.(*runtime.EventConsoleAPICalled); ok && e.Type == runtime.APITypeError {
			consoleErrors = append(consoleErrors, "console error observed")
		}
	})

	if err := chromedp.Run(ctx,
		chromedp.Navigate(base+"/"),
		chromedp.WaitReady("body"),
	); err != nil {
		t.Fatalf("chromedp.Run() error = %v", err)
	}
	if len(consoleErrors) > 0 {
		t.Errorf("home page produced %d console error(s), want 0", len(consoleErrors))
	}
}

func TestHealthRefreshSupportsNoJavaScriptPauseAndReducedMotion(t *testing.T) {
	base := testServer(t)

	t.Run("no JavaScript fallback", func(t *testing.T) {
		ctx := newBrowserCtx(t)
		var html string
		var refreshHref string
		if err := chromedp.Run(ctx,
			emulation.SetScriptExecutionDisabled(true),
			chromedp.Navigate(base+"/server/healthz"),
			chromedp.OuterHTML("html", &html),
			chromedp.Evaluate(`document.querySelector('a[data-health-refresh]')?.getAttribute('href') || ''`, &refreshHref),
		); err != nil {
			t.Fatalf("open health page with JavaScript disabled: %v", err)
		}
		if refreshHref != "/server/healthz" {
			t.Errorf("manual refresh link = %q, want the current health URL", refreshHref)
		}
		for _, want := range []string{"Last checked:", `<time datetime="`} {
			if !strings.Contains(html, want) {
				t.Errorf("server-rendered health page lacks %q", want)
			}
		}
		if strings.Contains(html, `class="auto-refresh"`) || strings.Contains(strings.ToLower(html), "http-equiv=\"refresh\"") {
			t.Fatal("health page emitted an automatic refresh without JavaScript")
		}
	})

	t.Run("pause and resume", func(t *testing.T) {
		ctx := newBrowserCtx(t)
		var state struct {
			InitialLabel string `json:"initialLabel"`
			InitialState string `json:"initialState"`
			PausedLabel  string `json:"pausedLabel"`
			PausedState  string `json:"pausedState"`
			PausedCount  string `json:"pausedCount"`
			ResumeLabel  string `json:"resumeLabel"`
			ResumeState  string `json:"resumeState"`
		}
		if err := chromedp.Run(ctx,
			chromedp.Navigate(base+"/server/healthz"),
			chromedp.WaitVisible("#countdown"),
			chromedp.Evaluate(`(() => {
				const button = document.querySelector('.auto-refresh button');
				const initialLabel = button.textContent;
				const initialState = button.getAttribute('aria-pressed');
				button.click();
				return { initialLabel, initialState, pausedLabel: button.textContent,
					pausedState: button.getAttribute('aria-pressed'),
					pausedCount: document.querySelector('#countdown').textContent };
			})()`, &state),
		); err != nil {
			t.Fatalf("open and pause health refresh: %v", err)
		}
		if state.InitialLabel != "Pause" || state.InitialState != "false" || state.PausedLabel != "Resume" || state.PausedState != "true" {
			t.Fatalf("health refresh pause state = %+v", state)
		}
		pausedCountBefore := state.PausedCount
		time.Sleep(1200 * time.Millisecond)
		if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
			const button = document.querySelector('.auto-refresh button');
			button.click();
			return { pausedCount: document.querySelector('#countdown').textContent,
				resumeLabel: button.textContent, resumeState: button.getAttribute('aria-pressed') };
		})()`, &state)); err != nil {
			t.Fatalf("resume health refresh: %v", err)
		}
		if state.PausedCount != pausedCountBefore || state.ResumeLabel != "Pause" || state.ResumeState != "false" {
			t.Fatalf("health refresh resume state = %+v", state)
		}
	})

	t.Run("reduced motion starts paused", func(t *testing.T) {
		ctx := newBrowserCtx(t)
		var state struct {
			Label  string `json:"label"`
			Paused string `json:"paused"`
		}
		features := []*emulation.MediaFeature{{Name: "prefers-reduced-motion", Value: "reduce"}}
		if err := chromedp.Run(ctx,
			emulation.SetEmulatedMedia().WithFeatures(features),
			chromedp.Navigate(base+"/server/healthz"),
			chromedp.WaitVisible("#countdown"),
			chromedp.Evaluate(`(() => {
				const button = document.querySelector('.auto-refresh button');
				return { label: button.textContent, paused: button.getAttribute('aria-pressed') };
			})()`, &state),
		); err != nil {
			t.Fatalf("open health page with reduced motion: %v", err)
		}
		if state.Label != "Resume" || state.Paused != "true" {
			t.Fatalf("reduced-motion health refresh state = %+v, want paused", state)
		}
	})
}

// TestSingleSubmitStateCanRecoverAndRetry covers the progressive submit
// enhancement and its error recovery in a real browser.
func TestSingleSubmitStateCanRecoverAndRetry(t *testing.T) {
	base := testServer(t)
	ctx := newBrowserCtx(t)

	var state struct {
		FirstBusy        bool `json:"firstBusy"`
		FirstLabel       bool `json:"firstLabel"`
		ButtonEnabled    bool `json:"buttonEnabled"`
		Recovered        bool `json:"recovered"`
		RetryAccepted    bool `json:"retryAccepted"`
		DuplicateBlocked bool `json:"duplicateBlocked"`
		AcceptedSubmits  int  `json:"acceptedSubmits"`
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(base+"/"),
		chromedp.WaitReady("body"),
		chromedp.Evaluate(`(() => {
			const form = document.createElement('form');
			form.method = 'post';
			const button = document.createElement('button');
			button.type = 'submit';
			button.className = 'btn btn-primary';
			button.dataset.loadingText = 'Saving...';
			button.textContent = 'Save';
			form.append(button);
			document.body.append(form);
			let acceptedSubmits = 0;
			form.addEventListener('submit', event => {
				if (!event.defaultPrevented) acceptedSubmits++;
				event.preventDefault();
			});
			const submit = () => {
				const event = new Event('submit', { bubbles: true, cancelable: true });
				form.dispatchEvent(event);
				return event.defaultPrevented;
			};
			submit();
			const firstBusy = form.dataset.submitting === 'true' && button.getAttribute('aria-busy') === 'true';
			const firstLabel = button.textContent === 'Saving...';
			const buttonEnabled = !button.disabled;
			form.dispatchEvent(new Event('submiterror', { bubbles: true }));
			const recovered = !form.dataset.submitting && !button.hasAttribute('aria-busy') && button.textContent === 'Save';
			submit();
			const retryAccepted = acceptedSubmits === 2;
			const duplicateBlocked = submit() && acceptedSubmits === 2;
			return { firstBusy, firstLabel, buttonEnabled, recovered, retryAccepted, duplicateBlocked, acceptedSubmits };
		})()`, &state),
	); err != nil {
		t.Fatalf("chromedp.Run() error = %v", err)
	}
	if !state.FirstBusy || !state.FirstLabel || !state.ButtonEnabled || !state.Recovered || !state.RetryAccepted || !state.DuplicateBlocked || state.AcceptedSubmits != 2 {
		t.Errorf("single-submit state did not lock, recover and retry correctly: %+v", state)
	}
}

// TestPublicPagesFitTheRequiredViewportMatrix checks every same-origin
// sitemap page and the authenticated component gallery at PART 16's viewport widths.
func TestPublicPagesFitTheRequiredViewportMatrix(t *testing.T) {
	base, token := testServerWithDebug(t)
	baseURL, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	sitemap := get(t, base+"/sitemap.xml", nil)
	if sitemap.StatusCode != 200 {
		t.Fatalf("GET sitemap status = %d", sitemap.StatusCode)
	}
	robots := get(t, base+"/robots.txt", nil)
	robotsBody := body(t, robots)
	var sitemapDoc struct {
		URLs []struct {
			Location string `xml:"loc"`
		} `xml:"url"`
	}
	sitemapBody := body(t, sitemap)
	if err := xml.Unmarshal([]byte(sitemapBody), &sitemapDoc); err != nil {
		t.Fatalf("decode sitemap: %v", err)
	}
	t.Logf("sitemap has %d entries; robots policy: %s", len(sitemapDoc.URLs), strings.TrimSpace(robotsBody))
	registeredPaths := []string{
		"/", "/server/about", "/server/terms", "/server/help", "/server/help/mcp",
		"/server/privacy", "/server/dpo", "/server/preferences", "/server/preferences/sync",
	}
	pages := append([]string(nil), registeredPaths...)
	seen := make(map[string]bool, len(pages))
	for _, page := range pages {
		seen[page] = true
	}
	sitemapPaths := make(map[string]bool, len(sitemapDoc.URLs))
	for _, entry := range sitemapDoc.URLs {
		parsed, err := url.Parse(entry.Location)
		if err != nil || parsed.Host == "" || parsed.Scheme != baseURL.Scheme {
			continue
		}
		path := parsed.EscapedPath()
		if path == "" {
			path = "/"
		}
		if parsed.RawQuery != "" {
			path += "?" + parsed.RawQuery
		}
		sitemapPaths[path] = true
		if !seen[path] {
			seen[path] = true
			pages = append(pages, path)
		}
	}
	pages = append(pages, "/__e2e_missing_page__")
	pages = append(pages, "/debug/components")
	for _, page := range registeredPaths {
		response := get(t, base+page, map[string]string{"Accept": "text/html"})
		if response.StatusCode != 200 {
			t.Errorf("GET %s returned %d, want 200", page, response.StatusCode)
		}
		if !sitemapPaths[page] {
			t.Errorf("public page %s is missing from the robots-allowed sitemap", page)
		}
	}
	viewports := []struct {
		width, height int64
	}{
		{320, 640}, {375, 812}, {390, 844}, {639, 800}, {640, 800},
		{767, 900}, {768, 1024}, {820, 1180}, {1023, 768}, {1024, 768},
		{1279, 800}, {1280, 800}, {1440, 900}, {1920, 1080},
	}
	ctx := newBrowserCtxWithTimeout(t, 30*time.Minute)
	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{
		"Authorization": "Bearer " + token,
	})); err != nil {
		t.Fatalf("set debug gallery authorization header: %v", err)
	}
	var consoleMu sync.Mutex
	var consoleIssues []string
	chromedp.ListenTarget(ctx, func(event interface{}) {
		issue := ""
		if called, ok := event.(*runtime.EventConsoleAPICalled); ok && (called.Type == runtime.APITypeError || called.Type == runtime.APITypeWarning) {
			issue = string(called.Type)
		} else if _, ok := event.(*runtime.EventExceptionThrown); ok {
			issue = "uncaught exception"
		}
		if issue != "" {
			consoleMu.Lock()
			consoleIssues = append(consoleIssues, issue)
			consoleMu.Unlock()
		}
	})
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		_, err := cdppage.AddScriptToEvaluateOnNewDocument(`(() => {
		window.__layoutShiftScore = 0;
		new PerformanceObserver(list => {
			for (const entry of list.getEntries()) if (!entry.hadRecentInput) window.__layoutShiftScore += entry.value;
		}).observe({ type: 'layout-shift', buffered: true });
	})()`).Do(ctx)
		return err
	})); err != nil {
		t.Fatalf("install layout shift observer: %v", err)
	}
	type layoutResult struct {
		ScrollWidth  int      `json:"scrollWidth"`
		ClientWidth  int      `json:"clientWidth"`
		Overflowing  []string `json:"overflowing"`
		EmptySelects int      `json:"emptySelects"`
		Unnamed      []string `json:"unnamed"`
		Undersized   []string `json:"undersized"`
		Overlaps     []string `json:"overlaps"`
		ZeroGaps     []string `json:"zeroGaps"`
		RawText      []string `json:"rawText"`
		Custom       []string `json:"custom"`
		Shifts       float64  `json:"shifts"`
		Headings     int      `json:"headings"`
	}
	for _, page := range pages {
		var pageShifts float64
		if err := chromedp.Run(ctx,
			chromedp.EmulateViewport(viewports[0].width, viewports[0].height),
			chromedp.Navigate(base+page),
			chromedp.WaitReady("body"),
			chromedp.Sleep(750*time.Millisecond),
			chromedp.Evaluate("window.__layoutShiftScore || 0", &pageShifts),
		); err != nil {
			t.Fatalf("navigate %s: %v", page, err)
		}
		for _, viewport := range viewports {
			configurations := []struct{ theme, direction string }{{theme: "dark", direction: "ltr"}}
			if viewport.width == 320 || viewport.width == 1280 {
				configurations = []struct{ theme, direction string }{
					{theme: "dark", direction: "ltr"}, {theme: "dark", direction: "rtl"},
					{theme: "light", direction: "ltr"}, {theme: "light", direction: "rtl"},
				}
			}
			for _, configuration := range configurations {
				theme, direction := configuration.theme, configuration.direction
				var result layoutResult
				if err := chromedp.Run(ctx,
					chromedp.EmulateViewport(viewport.width, viewport.height),
					chromedp.Evaluate(`(() => {
							const root = document.documentElement;
						document.querySelectorAll('.component-gallery-theme').forEach(section => {
							const show = section.dataset.theme === "`+theme+`" && section.dir === "`+direction+`";
							section.hidden = !show;
							section.style.display = show ? '' : 'none';
						});
						root.dataset.theme = "`+theme+`";
						root.dir = "`+direction+`";
						root.lang = "`+map[string]string{"ltr": "en", "rtl": "ar"}[direction]+`";
						root.style.setProperty('overflow-x', 'visible', 'important');
						document.body.style.setProperty('overflow-x', 'visible', 'important');
						const excluded = el => {
							const wrapper = el.closest('.table-wrapper, .code-block');
							return wrapper && wrapper !== el;
						};
						const visible = el => {
							const r = el.getBoundingClientRect(), style = getComputedStyle(el);
							const closedDetails = el.closest('details:not([open])');
							return r.width > 1 && r.height > 1 && style.display !== 'none' && style.visibility !== 'hidden' && Number(style.opacity) > 0 && style.clipPath !== 'inset(50%)' && (!el.matches('.skip-link') || el.matches(':focus')) && (!closedDetails || el.matches('summary'));
						};
						const exposedToAccessibility = el => {
							for (let node = el; node; node = node.parentElement) {
								const style = getComputedStyle(node);
								if (node.hidden || node.getAttribute('aria-hidden') === 'true' || style.display === 'none' || style.visibility === 'hidden') return false;
							}
							return true;
						};
						const hasName = el => {
							const labelledBy = (el.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean).map(id => document.getElementById(id)?.innerText.trim() || '').join(' ');
							const labels = [...(el.labels || [])].some(label => exposedToAccessibility(label) && label.textContent.trim()) || [...document.querySelectorAll('label[for]')].some(label => label.htmlFor === el.id && exposedToAccessibility(label) && label.textContent.trim());
							const buttonText = el.matches('button, [role=button]') ? el.textContent.trim() : '';
							const inputText = el.matches('input[type=button], input[type=submit], input[type=reset]') ? el.value.trim() : '';
							return Boolean((el.getAttribute('aria-label') || '').trim() || labelledBy.trim() || labels || buttonText || inputText);
						};
						const hitRect = el => {
							const labels = el.matches('input[type=checkbox], input[type=radio]') ? [...(el.labels || [])].filter(visible) : [];
							if (!labels.length) return el.getBoundingClientRect();
							const rects = labels.map(label => label.getBoundingClientRect());
							return { left: Math.min(...rects.map(rect => rect.left)), right: Math.max(...rects.map(rect => rect.right)), top: Math.min(...rects.map(rect => rect.top)), bottom: Math.max(...rects.map(rect => rect.bottom)), width: Math.max(...rects.map(rect => rect.right)) - Math.min(...rects.map(rect => rect.left)), height: Math.max(...rects.map(rect => rect.bottom)) - Math.min(...rects.map(rect => rect.top)) };
						};
						const overflowing = [...document.body.querySelectorAll('*')].filter(el => {
							if (excluded(el)) return false;
							const rect = el.getBoundingClientRect();
							return rect.left < -1 || rect.right > window.innerWidth + 1;
						}).slice(0, 8).map(el => el.tagName.toLowerCase() + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().replace(/\s+/g, '.') : ''));
						const selects = [...document.querySelectorAll('select')].filter(el => !el.options.length);
						const controls = [...document.querySelectorAll('input:not([type=hidden]), select, textarea, button')];
						const unnamed = controls.filter(el => visible(el) && !hasName(el)).map(el => el.outerHTML.slice(0, 120));
						const interactive = [...document.querySelectorAll('a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=switch], [role=radio], [role=tab]')].filter(visible);
						const describe = el => {
							const r = el.getBoundingClientRect(), p = el.parentElement;
							return el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + (typeof el.className === 'string' && el.className ? '.' + el.className.trim().replace(/\s+/g, '.') : '') + '[' + el.textContent.trim().slice(0, 30) + ']@' + Math.round(r.width) + 'x' + Math.round(r.height) + (p ? '<' + p.tagName.toLowerCase() + (typeof p.className === 'string' && p.className ? '.' + p.className.trim().replace(/\s+/g, '.') : '') + '>' : '');
						};
						const undersized = interactive.filter(el => {
							const r = hitRect(el);
							const minimum = window.innerWidth < 768 ? 44 : 24;
							return r.width < minimum || r.height < minimum;
						}).slice(0, 12).map(el => describe(el));
						const textElements = [...new Set([...document.querySelectorAll('h1,h2,h3,h4,h5,h6,p,li,td,th,label'), ...interactive])].filter(el => visible(el) && (interactive.includes(el) || el.innerText.trim())).map(el => ({ el, rect: el.getBoundingClientRect() })).sort((a, b) => a.rect.top - b.rect.top);
						const overlaps = [];
						for (let i = 0; i < textElements.length; i++) for (let j = i + 1; j < textElements.length && textElements[j].rect.top < textElements[i].rect.bottom - 2; j++) {
							const { el: a, rect: x } = textElements[i], { el: b, rect: y } = textElements[j];
							if (a.closest('#cookie-consent, #banner-dock, .toast-container') || b.closest('#cookie-consent, #banner-dock, .toast-container') || (a.matches('.skip-link') && !a.matches(':focus')) || (b.matches('.skip-link') && !b.matches(':focus'))) continue;
							if (a.contains(b) || b.contains(a)) continue;
							if (Math.min(x.right, y.right) - Math.max(x.left, y.left) > 2 && Math.min(x.bottom, y.bottom) - Math.max(x.top, y.top) > 2) overlaps.push(describe(a) + '/' + describe(b));
						}
						const zeroGaps = [...document.querySelectorAll('.section-card + .section-card, section + section, .form-actions + *')].filter(el => visible(el)).filter(el => {
							const previous = el.previousElementSibling, a = previous.getBoundingClientRect(), b = el.getBoundingClientRect();
							return Math.abs(b.top - a.bottom) < 1 && Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1;
						}).map(el => describe(el.previousElementSibling) + '/' + describe(el));
						const rawText = [...document.body.querySelectorAll('*')].filter(el => visible(el) && !el.closest('script,style,code,pre')).flatMap(el => [...el.childNodes].filter(n => n.nodeType === Node.TEXT_NODE).map(n => n.textContent.trim())).filter(text => (!/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.test$/.test(text) && /^([a-z_][a-z0-9_]*\.)+[a-z_][a-z0-9_]*$/.test(text)) || /undefined|null|NaN|\[object Object\]|\{\{|\}\}|TODO/.test(text)).slice(0, 8);
						const custom = [...document.querySelectorAll('.toggle-track, .tile, [role=radio], [role=tab]')].filter(visible).filter(el => {
							const container = el.matches('.toggle-track') ? el.closest('.toggle') : el.matches('.tile') ? el.closest('.cluster') : el.parentElement;
							const r = el.getBoundingClientRect(), p = container.getBoundingClientRect();
							return !r.width || !r.height || r.left < p.left - 1 || r.right > p.right + 1 || r.top < p.top - 1 || r.bottom > p.bottom + 1;
						}).map(el => el.outerHTML.slice(0, 120));
						return { scrollWidth: root.scrollWidth, clientWidth: root.clientWidth, overflowing, emptySelects: selects.length, unnamed, undersized, overlaps: overlaps.slice(0, 8), zeroGaps: zeroGaps.slice(0, 8), rawText, custom, headings: document.querySelectorAll('h1').length };
					})()`, &result),
				); err != nil {
					t.Fatalf("render %s at %dx%d %s/%s: %v", page, viewport.width, viewport.height, theme, direction, err)
				}
				result.Shifts = pageShifts
				if result.ScrollWidth > result.ClientWidth || len(result.Overflowing) > 0 {
					t.Errorf("%s overflows at %dx%d %s/%s: document=%d/%d elements=%s", page, viewport.width, viewport.height, theme, direction,
						result.ScrollWidth, result.ClientWidth, strings.Join(result.Overflowing, ", "))
				}
				if result.Headings != 1 {
					t.Errorf("%s has %d h1 headings at %dx%d %s/%s, want exactly one", page, result.Headings, viewport.width, viewport.height, theme, direction)
				}
				if result.EmptySelects+len(result.Unnamed) > 0 {
					t.Errorf("%s has empty or unnamed controls at %dx%d %s/%s: selects=%d controls=%s", page, viewport.width, viewport.height, theme, direction, result.EmptySelects, strings.Join(result.Unnamed, ", "))
				}
				if len(result.Undersized) > 0 {
					t.Errorf("%s has undersized targets at %dx%d %s/%s: %s", page, viewport.width, viewport.height, theme, direction, strings.Join(result.Undersized, ", "))
				}
				if len(result.Overlaps) > 0 || len(result.ZeroGaps) > 0 || len(result.RawText) > 0 || len(result.Custom) > 0 || result.Shifts >= 0.1 {
					t.Errorf("%s layout defect at %dx%d %s/%s: overlaps=%s zero-gaps=%s raw=%s custom=%s CLS=%.3f", page, viewport.width, viewport.height, theme, direction, strings.Join(result.Overlaps, ", "), strings.Join(result.ZeroGaps, ", "), strings.Join(result.RawText, ", "), strings.Join(result.Custom, ", "), result.Shifts)
				}
			}
		}
	}
	consoleMu.Lock()
	issues := len(consoleIssues)
	consoleMu.Unlock()
	if issues > 0 {
		t.Errorf("browser console reported %d warning, error, or uncaught exception events across public pages and the component gallery", issues)
	}
	var drawer struct {
		FullHeight bool `json:"fullHeight"`
		AllLinks   bool `json:"allLinks"`
	}
	if err := chromedp.Run(ctx,
		chromedp.EmulateViewport(320, 640),
		chromedp.Navigate(base+"/"),
		chromedp.WaitReady("body"),
		chromedp.Click(".nav-toggle"),
		chromedp.Sleep(350*time.Millisecond),
		chromedp.Evaluate(`(() => {
			const panel = document.querySelector('#nav-panel'), rect = panel.getBoundingClientRect();
			const expected = [...document.querySelectorAll('#navigation a')].map(link => link.href);
			const actual = [...panel.querySelectorAll('.nav-links a')].map(link => link.href);
			return { fullHeight: rect.top <= 0 && rect.bottom >= window.innerHeight, allLinks: expected.length === actual.length && expected.every((href, index) => href === actual[index]) };
		})()`, &drawer),
	); err != nil {
		t.Fatalf("open mobile navigation drawer: %v", err)
	}
	if !drawer.FullHeight || !drawer.AllLinks {
		t.Errorf("mobile navigation drawer = %+v, want full viewport height and every navigation link", drawer)
	}
	t.Logf("checked %d public/error/gallery pages at %d viewport sizes", len(pages), len(viewports))
}

func TestPublicPagesPassAxeInBothThemesAndDirections(t *testing.T) {
	base, token := testServerWithDebug(t)
	response := get(t, base+"/sitemap.xml", nil)
	if response.StatusCode != 200 {
		t.Fatalf("GET sitemap status = %d", response.StatusCode)
	}
	var sitemap struct {
		URLs []struct {
			Location string `xml:"loc"`
		} `xml:"url"`
	}
	if err := xml.Unmarshal([]byte(body(t, response)), &sitemap); err != nil {
		t.Fatalf("decode sitemap: %v", err)
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	pages := make([]string, 0, len(sitemap.URLs)+1)
	seen := make(map[string]bool, len(sitemap.URLs)+1)
	for _, path := range []string{
		"/", "/server/about", "/server/terms", "/server/help", "/server/help/mcp",
		"/server/privacy", "/server/dpo", "/server/preferences", "/server/preferences/sync",
	} {
		if !seen[path] {
			seen[path] = true
			pages = append(pages, path)
		}
	}
	for _, entry := range sitemap.URLs {
		parsed, err := url.Parse(entry.Location)
		if err != nil || parsed.Host != baseURL.Host || parsed.Scheme != baseURL.Scheme {
			continue
		}
		path := parsed.EscapedPath()
		if path == "" {
			path = "/"
		}
		if !seen[path] {
			seen[path] = true
			pages = append(pages, path)
		}
	}
	if !seen["/__e2e_missing_page__"] {
		pages = append(pages, "/__e2e_missing_page__")
	}
	pages = append(pages, "/debug/components")

	ctx := newBrowserCtxWithTimeout(t, 10*time.Minute)
	if err := chromedp.Run(ctx, network.SetExtraHTTPHeaders(network.Headers{
		"Authorization": "Bearer " + token,
	})); err != nil {
		t.Fatalf("set debug gallery authorization header: %v", err)
	}
	type violation struct {
		ID      string   `json:"id"`
		Impact  string   `json:"impact"`
		Help    string   `json:"help"`
		Targets []string `json:"targets"`
	}
	for _, page := range pages {
		for _, theme := range []string{"dark", "light"} {
			for _, direction := range []string{"ltr", "rtl"} {
				t.Run(fmt.Sprintf("%s/%s/%s", page, theme, direction), func(t *testing.T) {
					if err := chromedp.Run(ctx,
						chromedp.Navigate(base+page),
						chromedp.WaitReady("body"),
						chromedp.Evaluate(`(() => {
							document.documentElement.dataset.theme = "`+theme+`";
							document.documentElement.dir = "`+direction+`";
							document.documentElement.lang = "`+map[string]string{"ltr": "en", "rtl": "ar"}[direction]+`";
						})()`, nil),
						chromedp.Evaluate(axeSource, nil),
					); err != nil {
						t.Fatalf("prepare %s: %v", page, err)
					}
					var documentState struct {
						Title string `json:"title"`
						URL   string `json:"url"`
						HTML  string `json:"html"`
					}
					if err := chromedp.Run(ctx, chromedp.Evaluate(`({
						title: document.title,
						url: document.URL,
						html: document.documentElement.outerHTML.slice(0, 400)
					})`, &documentState)); err != nil {
						t.Fatalf("read document metadata for %s: %v", page, err)
					}
					var violations []violation
					evaluatePromise := func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
						return params.WithAwaitPromise(true)
					}
					err := chromedp.Run(ctx, chromedp.Evaluate(`axe.run(document, {
						runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] }
					}).then(result => result.violations.map(item => ({
						id: item.id,
						impact: item.impact,
						help: item.help,
						targets: item.nodes.map(node => node.target.join(" "))
					})))`, &violations, evaluatePromise))
					if err != nil {
						t.Fatalf("axe scan %s: %v", page, err)
					}
					for _, item := range violations {
						if item.ID == "document-title" {
							t.Logf("document URL=%q title=%q HTML prefix=%q", documentState.URL, documentState.Title, documentState.HTML)
						}
						t.Errorf("axe %s impact=%s: %s (%s)", item.ID, item.Impact, item.Help, strings.Join(item.Targets, ", "))
					}
				})
			}
		}
	}
}
