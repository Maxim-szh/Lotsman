package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReloadDirect(t *testing.T) {
	c := fixture(t)
	if !c.excluded("payments.example.org") {
		t.Fatal("missing protected label")
	}
	path := filepath.Join(t.TempDir(), "direct")
	apply := func(data string) bool {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return c.reloadDirect(path)
	}
	const host = "a.b.example.org"
	const other = "notexample.org"
	if !apply("*.Example.ORG. # test\n") || !c.excluded(host) || c.excluded(other) {
		t.Fatal("suffix boundary")
	}
	for _, bad := range []string{"# empty", "bad..org", "example.org\nhttp://bad"} {
		if apply(bad) || !c.excluded(other) || !c.bypass.Load().Matches(host) {
			t.Fatal("invalid reload relaxed policy")
		}
	}
	if !apply("example.net") || c.excluded(host) || !c.excluded("www.example.net") {
		t.Fatal("recovery")
	}
}
