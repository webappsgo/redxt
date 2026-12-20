package admin

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestIDEABootAssetAndTFTPPageRoutesMatchMountedRoutes(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller did not return the test source path")
	}
	ideaPath := filepath.Join(filepath.Dir(sourceFile), "..", "..", "..", "IDEA.md")
	content, err := os.ReadFile(ideaPath)
	if err != nil {
		t.Fatalf("read IDEA.md: %v", err)
	}
	want := make(map[string]struct{})
	inPageRoutes := false
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "### ") {
			if inPageRoutes {
				break
			}
			inPageRoutes = line == "### Page routes"
			continue
		}
		if !inPageRoutes || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(line, "|")
		if len(cells) < 4 {
			continue
		}
		method := strings.TrimSpace(cells[1])
		path := strings.Trim(strings.TrimSpace(cells[2]), "`")
		if strings.Contains(path, "/server/{admin_path}/boot-assets") || strings.Contains(path, "/server/{admin_path}/tftp/access") {
			want[method+" "+path] = struct{}{}
		}
	}
	if len(want) == 0 {
		t.Fatal("IDEA.md has no boot-asset or TFTP admin page routes")
	}
	const base = "/server/administration"
	var handler Handler
	got := make(map[string]struct{})
	for _, route := range append(handler.bootAssetPageRoutes(base), handler.tftpAccessPageRoutes(base)...) {
		path := strings.Replace(route.path, base, "/server/{admin_path}", 1)
		got[route.method+" "+path] = struct{}{}
	}
	for route := range want {
		if _, ok := got[route]; !ok {
			t.Errorf("IDEA.md admin page route %q is not mounted", route)
		}
	}
	for route := range got {
		if _, ok := want[route]; !ok {
			t.Errorf("mounted admin page route %q is missing from IDEA.md", route)
		}
	}
}
