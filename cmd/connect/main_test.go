package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestRestrictions(t *testing.T) {
	for _, s := range []string{"0.0.0.0:18081", "[::]:8080", "127.0.0.1:53", "localhost:8080"} {
		if loopback(s) {
			t.Fatal(s)
		}
	}
	if !loopback("127.0.0.1:18081") {
		t.Fatal("loopback rejected")
	}
	for _, s := range []string{"192.168.0.9", "198.18.1.1", "127.0.0.1", "100.64.1.3", "169.254.169.254", "::1"} {
		if public(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"example.internal", "example.local", "10.0.0.1", "example.org/path", "user@host.test", "*.org"} {
		if hostname(s) {
			t.Fatal(s)
		}
	}
	p := filepath.Join(t.TempDir(), "permit")
	if err := os.WriteFile(p, []byte("www.example.org 192.0.2.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !permitted(p, "www.example.org", "192.0.2.1") || permitted(p, "example.org", "192.0.2.1") || permitted(p, "www.example.org", "192.0.2.2") {
		t.Fatal("target scope")
	}
	os.Chmod(p, 0666)
	if permitted(p, "www.example.org", "192.0.2.1") {
		t.Fatal("insecure file")
	}
}
