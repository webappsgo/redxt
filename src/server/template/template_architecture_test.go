package template

import "testing"

func TestContextShellPartialsAreDefined(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, name := range []string{
		"partial/head", "partial/skip_links", "partial/banner_dock", "partial/toast",
		"partial/scripts", "public/header", "public/nav", "public/footer",
		"public/actions_guest", "public/actions_user", "admin/skip_links",
		"admin/banner_dock", "admin/header", "admin/sidebar", "admin/footer", "admin/scripts",
	} {
		if set.pages["home"].Lookup(name) == nil {
			t.Errorf("shell partial %q is not defined", name)
		}
	}
	if set.pages["account"].Lookup("account/subnav") == nil {
		t.Error("account subnavigation partial is not defined")
	}
	for _, name := range []string{"adminhead", "adminfoot", "home", "adminpages"} {
		if set.pages["home"].Lookup(name) != nil {
			t.Errorf("page set for home unexpectedly includes %q", name)
		}
	}
	for _, name := range []string{"base", "body", "content"} {
		if set.pages["home"].Lookup(name) == nil {
			t.Errorf("public page composition is missing %q", name)
		}
	}
	for _, name := range []string{"base", "body", "content"} {
		if set.pages["adminpages"].Lookup(name) == nil {
			t.Errorf("admin page composition is missing %q", name)
		}
	}
}
