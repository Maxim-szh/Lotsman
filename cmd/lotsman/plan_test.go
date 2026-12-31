package main

import (
	"example.org/lotsman/internal/direct"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStagePlan(t *testing.T) {
	for _, r := range []string{"198.18.0.0/15", "172.31.0.0/16", "172.31.254.128/25", "bad"} {
		d := t.TempDir()
		if os.Chmod(d, 0700) != nil {
			t.Fatal("dir")
		}
		for f, v := range map[string]string{"names": "example.org\nexample.com\n", "reserved": r} {
			if err := os.WriteFile(filepath.Join(d, f), []byte(v), 0600); err != nil {
				t.Fatal(err)
			}
		}
		err := stagePlan(d)
		if r != "198.18.0.0/15" {
			if err == nil {
				t.Fatal("overlap accepted")
			}
			continue
		}
		if err != nil || stagePlan(d) == nil {
			t.Fatal("invalid staging", err)
		}
		c := fixture(t)
		if err := c.loadServices(filepath.Join(d, "services.json")); err != nil || len(c.manual) != 2 {
			t.Fatal("services", err)
		}
		pairs, err := c.plannedPairs(filepath.Join(d, "aliases.json"))
		if err != nil || !strings.HasPrefix(pairs, "example.com=172.31.254.1@") || !strings.Contains(pairs, "example.org=172.31.254.2@") {
			t.Fatal("assignment", err)
		}
		cfg := aliasConfig(pairs)
		cfg.aliasPlanPath = filepath.Join(d, "aliases.json")
		if err := c.configureQUIC(cfg); err != nil {
			t.Fatal(err)
		}
		if len(c.quicSet()) != 0 {
			t.Fatal("manual route without verification")
		}
	}
}

func TestOnlyExactOverride(t *testing.T) {
	c := fixture(t)
	h := "www.example.org"
	c.parentOverrides.Store(h, true)
	b := direct.List{"example.org": true}
	c.bypass.Store(&b)
	if c.excluded(h) || !c.excluded("other.example.org") || !c.excluded("x."+h) {
		t.Fatal("scope")
	}
	b[h] = true
	if !c.excluded(h) {
		t.Fatal("exact deny lost")
	}
	delete(b, h)
	b["org"] = true
	if !c.excluded(h) {
		t.Fatal("broader deny lost")
	}
}

func TestRuntimeAliasRotation(t *testing.T) {
	c := fixture(t)
	cfg := aliasConfig("example.com=172.31.254.1@" + ip.String())
	cfg.aliasPlanPath = "test"
	if err := c.configureQUIC(cfg); err != nil {
		t.Fatal(err)
	}
	bind := func(h string, a netip.Addr) netip.Addr {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.bindVerifiedLocked(h, a)
	}
	if bind("bank.example.com", ip).IsValid() || bind("example.org", netip.MustParseAddr("10.0.0.1")).IsValid() {
		t.Fatal("unsafe binding")
	}
	a := bind("example.org", ip)
	if a.String() != "172.31.254.2" {
		t.Fatal("allocation")
	}
	c.noteDNS("example.org", []netip.Addr{ip.Next()})
	if _, ok := c.quicFresh[a]; ok {
		t.Fatal("stale pin")
	}
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				bind("example.org", ip.Next())
			} else {
				c.mapping(a)
				c.publishAliases(c.quicSet(), time.Now())
				c.noteDNS("example.com", []netip.Addr{ip})
			}
		}()
	}
	wg.Wait()
	if h, v := c.mapping(a); h != "example.org" || v != ip.Next() {
		t.Fatal("pin not replaced")
	}
	if len(c.quicSet()) != 0 {
		t.Fatal("no confirmed relay")
	}
}
