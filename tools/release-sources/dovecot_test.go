package main

import (
	"strings"
	"testing"
)

func TestDovecotSourceForms(t *testing.T) {
	const core = "https://api.github.com/repos/dovecot/core/tarball/0cbb641e3e88d1616c2e8c1ff109c67c0985ddc6"
	const pigeonhole = "https://api.github.com/repos/dovecot/pigeonhole/tarball/742bb8923b5aab398f8d962e827fcde7ad4a3f73"
	const json = "https://api.github.com/repos/rxi/json.lua/tarball/d1e3b0f5d0f3d3493c7dadd0bb54135507fcebd7"
	const aux = "https://dovecot.org/releases/2.4/dovecot-2.4.5.tar.gz"
	for _, tc := range []struct{ url, name, version string }{
		{core, "dovecot/core", "0cbb641e3e88d1616c2e8c1ff109c67c0985ddc6"},
		{pigeonhole, "dovecot/pigeonhole", "742bb8923b5aab398f8d962e827fcde7ad4a3f73"},
		{json, "rxi/json.lua", "d1e3b0f5d0f3d3493c7dadd0bb54135507fcebd7"},
		{aux, "dovecot/auxiliary", "2.4.5"},
	} {
		c, err := addComponent(tc.url, strings.Repeat("a", 64))
		if err != nil || c.Name != tc.name || c.Version != tc.version || c.License == "" || c.SHA256 != "sha256:"+strings.Repeat("a", 64) {
			t.Fatalf("%s: %+v, %v", tc.url, c, err)
		}
	}
	for _, url := range []string{
		strings.Replace(core, "0cbb641e3e88d1616c2e8c1ff109c67c0985ddc6", "main", 1),
		strings.Replace(core, "dovecot/core", "unreviewed/repo", 1),
		core + "?redirect=1", core + "/", strings.Replace(core, "https:", "http:", 1),
		strings.Replace(aux, "2.4.5.tar", "2.4.6.tar", 1),
		strings.Replace(aux, "dovecot.org", "dovecot.org.invalid", 1),
	} {
		if _, err := addComponent(url, strings.Repeat("a", 64)); err == nil {
			t.Errorf("accepted undeclared source form %s", url)
		}
	}
	if _, err := addComponent(core, ""); err == nil {
		t.Fatal("accepted source without checksum")
	}
}

func TestDovecotRequiresAllSourceComponents(t *testing.T) {
	in := unboundRow(t)
	in.target = "dovecot"
	in.tested = mustJSON(t, map[string]any{"dovecot": map[string]string{"containerimage.config.digest": cfgA}})
	_, _, findings := buildRow(in)
	for _, component := range []string{"dovecot/core", "dovecot/auxiliary", "dovecot/pigeonhole", "rxi/json.lua"} {
		if !strings.Contains(strings.Join(findings, "\n"), "lacks its component download:"+component) {
			t.Errorf("missing %s was not rejected: %v", component, findings)
		}
	}
}
