package main

import (
	"context"
	"example.org/lotsman/gate"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRootPeer(t *testing.T) {
	for h, want := range map[string]string{"example.org": "www.example.org", "www.example.co.uk": "example.co.uk", "img.example.com": "", "co.uk": "", "example.internal": "", "www.github.io": "", "home.local": ""} {
		if got := rootPeer(h); got != want {
			t.Errorf("%s => %s", h, got)
		}
	}
}
func TestDiscoveryIsolation(t *testing.T) {
	c := fixture(t)
	c.jobs = make(chan related, 8)
	c.exclude = []string{"ads.example.org"}
	c.dependencies("example.org", strings.NewReader(`<script src="https://ads.example.org/ad.js"></script><img src="https://other.example.net/img.png"><script src="https://cdn.example.org/public.js"></script><img src="https://cdn.example.org/x.jpg"><img src="https://img.example.internal/x.png">`))
	if len(c.jobs) != 1 || (<-c.jobs).host != "cdn.example.org" || c.discovered.Load() != 3 {
		t.Fatal("unexpected dependency scope")
	}
}
func TestSeparateDecision(t *testing.T) {
	c := fixture(t)
	c.pair = true
	stop := c.maintenance(t.Context(), "")
	defer stop()
	started := make(chan struct{}, 1)
	c.check = func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
		if h == "www.example.com" {
			select {
			case started <- struct{}{}:
			default:
			}
			return true, gate.Inconclusive
		}
		if h == "example.com" {
			_, e := d(ctx)
			if e.Error() == "direct" {
				return false, gate.EarlyReset
			}
		}
		return true, gate.Inconclusive
	}
	r, _ := c.target("example.com", []netip.Addr{ip}, ip)
	done := make(chan error, 1)
	go func() { done <- r.Prepare(t.Context()) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("not scheduled")
	}
	if err := <-done; err != nil || !r.BackupActive() {
		t.Fatal("parent not ready")
	}
	peer, _ := c.target("www.example.com", []netip.Addr{ip}, ip)
	if peer.BackupActive() {
		t.Fatal("inherited route")
	}
}

func TestCutQueue(t *testing.T) {
	c := fixture(t)
	c.cut = true
	c.jobs = make(chan related, 1)
	h := "example.org"
	c.queueCut(h, ip)
	if len(c.jobs) > 0 {
		t.Fatal("no evidence")
	}
	c.stats.update(h, func(e *evidence, n *counts) { e.Cuts = 2; e.CutTime = time.Now().Unix() })
	c.queueCut(h, netip.MustParseAddr("10.0.0.2"))
	c.exclude = []string{h}
	c.queueCut(h, ip)
	if len(c.jobs) > 0 {
		t.Fatal("protected")
	}
	c.exclude = nil
	c.queueCut(h, ip)
	if len(c.jobs) != 1 {
		t.Fatal("not scheduled")
	}
	if got := <-c.jobs; got.pin != ip || got.host != h {
		t.Fatal("wrong pin")
	}
	c.queueCut(h, ip)
	if len(c.jobs) != 0 {
		t.Fatal("duplicate")
	}
}
