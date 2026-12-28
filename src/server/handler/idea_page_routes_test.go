package handler

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/swagger"
)

func TestIDEAZonePageRoutesMatchMountedRoutes(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller did not return the test source path")
	}
	ideaPath := filepath.Join(filepath.Dir(sourceFile), "..", "..", "..", "IDEA.md")
	content, err := os.ReadFile(ideaPath)
	if err != nil {
		t.Fatalf("read IDEA.md: %v", err)
	}
	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry, true, true); err != nil {
		t.Fatalf("register server API operations: %v", err)
	}
	if err := RegisterAPIOperations(registry); err != nil {
		t.Fatalf("register project API operations: %v", err)
	}
	registeredAPI := make(map[string]struct{})
	for _, route := range registry.Operations() {
		path := route.FullPath("/api/{api_version}")
		registeredAPI[route.Method+" "+path] = struct{}{}
	}
	want := parseIDEAPageRoutes(t, string(content), registeredAPI)
	for route := range want {
		if strings.Contains(route, "/server/{admin_path}/agents") {
			delete(want, route)
		}
		if strings.Contains(route, "/server/{admin_path}/domains") {
			delete(want, route)
		}
		if strings.Contains(route, "/server/{admin_path}/boot-assets") || strings.Contains(route, "/server/{admin_path}/tftp/access") {
			delete(want, route)
		}
		if strings.Contains(route, "/server/{admin_path}/dns/forwarding") {
			delete(want, route)
		}
		if strings.Contains(route, "/server/{admin_path}/dns/client-credentials") {
			delete(want, route)
		}
		if strings.Contains(route, "/server/{admin_path}/network/i2p") {
			delete(want, route)
		}
	}
	got := make(map[string]struct{})
	for _, route := range (&Handler{}).projectZoneWebRoutes() {
		key := route.Method + " " + route.Path
		if _, duplicate := got[key]; duplicate {
			t.Errorf("mounted page route %q is registered more than once", key)
		}
		got[key] = struct{}{}
	}
	for route := range want {
		if _, exists := got[route]; !exists {
			t.Errorf("IDEA.md page route %q is not mounted", route)
		}
	}
	for route := range got {
		if _, exists := want[route]; !exists {
			t.Errorf("mounted page route %q is missing from IDEA.md", route)
		}
	}
}

func TestIDEAVersionedAPIRoutesAreRegistered(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller did not return the test source path")
	}
	ideaPath := filepath.Join(filepath.Dir(sourceFile), "..", "..", "..", "IDEA.md")
	content, err := os.ReadFile(ideaPath)
	if err != nil {
		t.Fatalf("read IDEA.md: %v", err)
	}
	want := parseIDEAVersionedAPIRoutes(t, string(content))
	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry, true, true); err != nil {
		t.Fatalf("register server API operations: %v", err)
	}
	if err := RegisterAPIOperations(registry); err != nil {
		t.Fatalf("register user API operations: %v", err)
	}
	registered := make(map[string]struct{})
	for _, operation := range registry.Operations() {
		registered[operation.Method+" "+operation.FullPath("/api/{api_version}")] = struct{}{}
	}
	var missing []string
	for route := range want {
		if _, exists := registered[route]; !exists {
			missing = append(missing, route)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Fatalf("IDEA.md versioned API routes missing from the shared server API contract: %s", strings.Join(missing, ", "))
	}
}

func parseIDEAVersionedAPIRoutes(t *testing.T, content string) map[string]struct{} {
	t.Helper()
	rows := make(map[string]struct{})
	inSection, haveHeader := false, false
	pathColumn, methodColumn := -1, -1
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "### ") {
			if inSection {
				break
			}
			inSection = line == "### API routes"
			continue
		}
		if !inSection || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := splitMarkdownRow(line)
		if !haveHeader {
			for index, cell := range cells {
				switch strings.ToLower(cell) {
				case "path", "endpoint", "route", "api route":
					pathColumn = index
				case "method", "methods":
					methodColumn = index
				}
			}
			if pathColumn < 0 || methodColumn < 0 {
				t.Fatal("IDEA.md ### API routes must have Path and Method columns")
			}
			haveHeader = true
			continue
		}
		if len(cells) <= pathColumn || len(cells) <= methodColumn || strings.Trim(cells[0], "-: ") == "" {
			continue
		}
		path := strings.Trim(strings.TrimSpace(cells[pathColumn]), "`")
		method := strings.ToUpper(strings.Trim(strings.TrimSpace(cells[methodColumn]), "`"))
		if !strings.HasPrefix(path, "/api/{api_version}/") {
			continue
		}
		if !validPageRouteMethod(method) {
			t.Fatalf("invalid IDEA.md API route method %q in row %q", method, line)
		}
		key := method + " " + path
		if _, duplicate := rows[key]; duplicate {
			t.Fatalf("duplicate IDEA.md API route %q", key)
		}
		rows[key] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan IDEA.md: %v", err)
	}
	if !inSection || !haveHeader || len(rows) == 0 {
		t.Fatal("IDEA.md must define a nonempty ### API routes table")
	}
	return rows
}

func parseIDEAPageRoutes(t *testing.T, content string, registeredAPI map[string]struct{}) map[string]struct{} {
	t.Helper()
	rows := make(map[string]struct{})
	inSection, haveHeader := false, false
	columns := map[string]int{}
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "### ") {
			if inSection {
				break
			}
			inSection = line == "### Page routes"
			continue
		}
		if !inSection || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := splitMarkdownRow(line)
		if !haveHeader {
			for index, cell := range cells {
				columns[strings.ToLower(cell)] = index
			}
			for _, name := range []string{"path", "method", "page or action", "auth", "purpose", "form fields", "paired api route"} {
				if _, ok := columns[name]; !ok {
					t.Fatalf("IDEA.md ### Page routes must have a %q column", name)
				}
			}
			haveHeader = true
			continue
		}
		if strings.Trim(cells[0], "-: ") == "" {
			continue
		}
		cell := func(name string) string {
			index := columns[name]
			if index >= len(cells) {
				return ""
			}
			return strings.TrimSpace(cells[index])
		}
		path := strings.Trim(cell("path"), "`")
		method := strings.ToUpper(strings.Trim(cell("method"), "`"))
		if !strings.HasPrefix(path, "/") || !validPageRouteMethod(method) || cell("page or action") == "" || cell("auth") == "" || cell("purpose") == "" {
			t.Fatalf("invalid IDEA.md page-route row %q", line)
		}
		if cell("form fields") == "" {
			t.Fatalf("IDEA.md page-route row must declare form fields or N/A: %q", line)
		}
		if method == "POST" {
			apiMethod, apiPath, ok := pairedAPI(cell("paired api route"))
			if !ok {
				t.Fatalf("IDEA.md form action has an invalid paired API route: %q", line)
			}
			apiKey := apiMethod + " " + apiPath
			if _, exists := registeredAPI[apiKey]; !exists {
				t.Errorf("IDEA.md page action %q pairs with unregistered API route %q", method+" "+path, apiKey)
			}
			apiRow := "| " + apiMethod + " | `" + apiPath + "` |"
			if !strings.Contains(content, apiRow) {
				t.Errorf("IDEA.md page action %q pairs with API route %q missing from ### API routes", method+" "+path, apiKey)
			}
		} else if cell("paired api route") != "N/A" {
			t.Fatalf("IDEA.md page row must use N/A for its paired API route: %q", line)
		}
		key := method + " " + path
		if _, duplicate := rows[key]; duplicate {
			t.Fatalf("duplicate IDEA.md page route %q", key)
		}
		rows[key] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan IDEA.md: %v", err)
	}
	if !inSection || !haveHeader || len(rows) == 0 {
		t.Fatal("IDEA.md must define a nonempty ### Page routes table")
	}
	return rows
}

func pairedAPI(value string) (string, string, bool) {
	value = strings.Trim(strings.TrimSpace(value), "`")
	space := strings.IndexByte(value, ' ')
	if space <= 0 {
		return "", "", false
	}
	method := value[:space]
	path := strings.Trim(strings.TrimSpace(value[space+1:]), "`.,()")
	return method, path, strings.HasPrefix(path, "/api/")
}

func validPageRouteMethod(method string) bool {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	default:
		return false
	}
}

func splitMarkdownRow(line string) []string {
	line = strings.TrimSpace(strings.Trim(line, "|"))
	cells := strings.Split(line, "|")
	for index := range cells {
		cells[index] = strings.TrimSpace(cells[index])
	}
	return cells
}
