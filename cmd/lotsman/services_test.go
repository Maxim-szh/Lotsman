package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"example.org/lotsman/gate"
)

func TestServiceRules(t *testing.T) {
	c := fixture(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "services.json")
	if err := c.loadServices(path); err != nil {
		t.Fatal(err)
	}
	h := "www.example.org"
	for _, s := range []string{"127.0.0.1", "bad/path", "example.internal", "*.example.org", "localhost"} {
		c.api(request{Method: "reserve", Host: s})
		if len(c.manual) != 0 {
			t.Fatal("unprotected rule", s)
		}
	}
	c.api(request{Method: "reserve", Host: h})
	next := fixture(t)
	if err := next.loadServices(path); err != nil || !next.manual[h] {
		t.Fatal(err)
	}
	r, err := next.target(h, []netip.Addr{ip}, ip)
	if err != nil || !r.BackupActive() {
		t.Fatal("manual route missing")
	}
	next.api(request{Method: "unreserve", Host: h})
	if r.BackupActive() || len(next.manual) != 0 {
		t.Fatal("stale route")
	}
	next.stats.update(h, func(e *evidence, n *counts) {
		e.Service = h
		e.Confirmed = "scope"
		e.Expires = time.Now().Add(retention).Unix()
	})
	next.stats.update("normal.example.org", func(e *evidence, n *counts) { e.Reason = "tls_ok" })
	rows := next.api(request{Method: "services"}).(map[string]any)["services"].(map[string]int64)
	if len(rows) != 1 || rows[h] == 0 {
		t.Fatal("wrong list")
	}
	next.api(request{Method: "unreserve", Host: h})
	if next.stats.get(h).Service != "" {
		t.Fatal("name retained")
	}
}
func TestMonthlyProof(t *testing.T) {
	c := fixture(t)
	h := "www.example.org"
	ctx := context.WithValue(t.Context(), foregroundKey{}, true)
	hits := 0
	c.check = func(context.Context, string, gate.Dial) (bool, gate.Failure) { hits++; return true, gate.Inconclusive }
	check := func(pin netip.Addr) {
		c.cache = nil
		r, err := c.target(h, []netip.Addr{pin}, pin)
		if err != nil || r.Prepare(ctx) != nil {
			t.Fatal("prepare")
		}
	}
	check(ip)
	if c.stats.get(h).HealthyUntil < time.Now().Add(29*24*time.Hour).Unix() {
		t.Fatal("no monthly proof")
	}
	check(ip)
	if hits != 1 {
		t.Fatal("extra TLS probe")
	}
	check(netip.MustParseAddr("8.8.8.8"))
	if hits != 2 {
		t.Fatal("used stale proof")
	}
	c.invalidate(h)
	if c.stats.get(h).Healthy != "" {
		t.Fatal("did not clear")
	}
}
