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

func TestEndpointReload(t *testing.T) {
	c := fixture(t)
	h := "example.com"
	dial, _, _ := c.backupFor(h, ip)
	path := filepath.Join(t.TempDir(), "deny")
	if os.WriteFile(path, []byte(ip.String()+"\n"), 0600) != nil || !c.reloadDirect(path) || !c.protectedIP(ip) {
		t.Fatal("missing IP exclusion")
	}
	if conn, err := dial(t.Context()); err == nil || conn != nil {
		t.Fatal("old dial allowed")
	}
	if c.excluded(h) {
		t.Fatal("IP treated as a host rule")
	}
}

func TestTwoLetterZonesFollowOperatorPolicy(t *testing.T) {
	c := fixture(t)
	for a := 'a'; a <= 'z'; a++ {
		for b := 'a'; b <= 'z'; b++ {
			zone := string([]rune{a, b})
			h := "public.example." + zone
			c.exclude = nil
			if c.excluded(h) {
				t.Fatalf("implicit exclusion for %s", zone)
			}
			c.exclude = []string{zone}
			if !c.excluded(h) || c.excluded(h+"x") {
				t.Fatalf("invalid suffix match for %s", zone)
			}
		}
	}
}
