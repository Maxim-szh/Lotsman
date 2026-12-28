package resolver

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScopeReload(t *testing.T) {
	d := t.TempDir()
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(d, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := resolver{path: filepath.Join(d, "domains"), denyPath: filepath.Join(d, "direct")}
	write("domains", "example.org\ncdn.example.net\nbank.example.org")
	write("direct", "*.safe.example.org\nCDN.Example.Net # excluded")
	write("site-roots", "example.org")
	if s.reload() != nil || !s.routed("static.example.org") || s.routed("bank.example.org") || s.routed("login.example.org") || s.routed("cdn.example.net") || s.routed("a.safe.example.org") || s.routed("notexample.org") {
		t.Fatal("scope")
	}
	for _, bad := range []string{"co.uk", "com", "missing.example.org"} {
		write("site-roots", bad)
		if s.reload() == nil || !s.routed("static.example.org") {
			t.Fatal("non-atomic reload")
		}
	}
	write("site-roots", "")
	if s.reload() != nil || s.routed("static.example.org") || !s.routed("example.org") {
		t.Fatal("exact mode")
	}
	write("direct", "invalid entry")
	if s.reload() == nil || s.routed("cdn.example.net") {
		t.Fatal("missing exception")
	}
	s.real = true
	if s.routed("example.org") {
		t.Fatal("real addresses required")
	}
}
func TestEmptyLegacySnapshot(t *testing.T) {
	s := resolver{path: filepath.Join(t.TempDir(), "domains")}
	for _, extra := range []string{"", "example.org"} {
		if err := os.WriteFile(s.path, []byte("empty.invalid\n"+extra), 0600); err != nil {
			t.Fatal(err)
		}
		if s.reload() != nil || s.routed("empty.invalid") || s.routed("example.org") != (extra != "") {
			t.Fatal("placeholder affected routing")
		}
	}
}
